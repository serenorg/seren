mod config;
mod docs;
mod error;
mod managed_agent;
#[cfg(feature = "telemetry")]
mod metrics;
mod middleware;
mod money;
mod oauth;
mod passwords;
mod reply_pictures;
mod server;
mod skills;
mod telemetry;
mod wallet;

pub use passwords::{DelegationFieldChoice, approve_managed_agent_setup_locally};

use anyhow::Result;
use axum::extract::State;
use axum::response::IntoResponse;
use config::{AuthConfig, Config};
use lru::LruCache;
use oauth::routes::OAuthState;
use oauth::store::TokenStore;
use rmcp::ServiceExt;
use server::SerenMcpServer;
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Canonical name for the MCP server binary/service.
pub(crate) const MCP_SERVER_NAME: &str = "seren-mcp";

/// HTTP Bearer auth realm used in WWW-Authenticate challenges.
pub(crate) const MCP_AUTH_REALM: &str = MCP_SERVER_NAME;

/// Response headers that flag when an MCP request failed because the upstream
/// Seren session must be re-established. Browser clients can only read these
/// when they are listed in `Access-Control-Expose-Headers` (see the OAuth-mode
/// CORS layer), so the same signal is mirrored in the JSON body.
pub(crate) const REAUTH_REQUIRED_HEADER: &str = "x-seren-reauth-required";
pub(crate) const REAUTH_REASON_HEADER: &str = "x-seren-reauth-reason";

/// Stable `reauth_reason` codes surfaced to MCP/OAuth clients. These are part
/// of the public response contract; do not rename without a compatibility plan.
pub(crate) const REAUTH_REASON_REFRESH_TOKEN_MISSING: &str = "upstream_refresh_token_missing";
pub(crate) const REAUTH_REASON_AUTHORIZATION_EXPIRED: &str = "upstream_authorization_expired";
pub(crate) const REAUTH_REASON_TOKEN_PERSIST_FAILED: &str = "upstream_token_persist_failed";

/// Health check state with optional database store
#[derive(Clone)]
struct HealthCheckState {
    store: Option<Arc<TokenStore>>,
}

/// Liveness probe - process is alive and the HTTP stack is responding.
async fn livez() -> impl IntoResponse {
    axum::http::StatusCode::OK
}

/// Readiness probe - verifies required dependencies before taking traffic.
async fn readyz(
    State(state): State<HealthCheckState>,
) -> Result<impl IntoResponse, (axum::http::StatusCode, axum::Json<serde_json::Value>)> {
    // Check database connectivity if store is available
    if let Some(store) = &state.store
        && let Err(e) = store.health_check().await
    {
        tracing::error!("Health check failed: database unavailable: {}", e);
        return Err((
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "status": "unhealthy",
                "service": MCP_SERVER_NAME,
                "version": env!("CARGO_PKG_VERSION"),
                "error": "database unavailable"
            })),
        ));
    }

    Ok(axum::Json(serde_json::json!({
        "status": "healthy",
        "service": MCP_SERVER_NAME,
        "version": env!("CARGO_PKG_VERSION")
    })))
}

/// Auth state for simple token-based HTTP mode
#[derive(Clone)]
struct SimpleAuthState {
    token: String,
}

/// Auth state for OAuth mode with MCP JWT validation
#[derive(Clone)]
struct OAuthAuthState {
    store: TokenStore,
    /// API key validation cache with TTL (reduces backend calls for repeated API key auth).
    ///
    /// When users authenticate with API keys instead of OAuth, we cache the validated
    /// user info to avoid hitting the backend /auth/me endpoint on every request.
    /// Cache entries expire after 5 minutes (similar to Neon's approach).
    api_key_cache: Arc<Mutex<LruCache<String, CachedApiKeyValidation>>>,
    /// Positive token-hash lookups, bounded by session expiry and a short cache lifetime.
    /// Revocation becomes visible when this cache expires or an authoritative read rejects it.
    oauth_token_cache: OAuthTokenCache,
    /// Token storage has a separate failure domain from upstream OAuth and API-key validation.
    token_store_circuit_breaker: Arc<oauth::circuit_breaker::OAuthCircuitBreaker>,
    /// Shared OAuth state for endpoints and configuration.
    oauth_state: Arc<OAuthState>,
}

type JsonError = (axum::http::StatusCode, axum::Json<serde_json::Value>);

fn authenticated_user_id_from_headers(
    headers: &axum::http::HeaderMap,
) -> std::result::Result<Uuid, JsonError> {
    let user_id = headers
        .get(axum::http::HeaderName::from_static("x-user-id"))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v.trim()).ok())
        .ok_or_else(|| {
            (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({
                    "error": "unauthorized",
                    "error_description": "Authenticated user is missing",
                })),
            )
        })?;
    Ok(user_id)
}

/// Delete a hosted Seren Passwords agent credential for the authenticated user.
async fn delete_hosted_passwords_agent(
    State(state): State<OAuthAuthState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(identity_id): axum::extract::Path<Uuid>,
) -> std::result::Result<axum::http::StatusCode, JsonError> {
    let user_id = authenticated_user_id_from_headers(&headers)?;

    state
        .store
        .delete_hosted_passwords_agent(user_id, identity_id)
        .await
        .map_err(|e| {
            tracing::error!(
                event = "hosted_passwords_agent_delete_failed",
                user_id = %user_id,
                identity_id = %identity_id,
                error = %e,
                "Failed to delete hosted Seren Passwords agent"
            );
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "server_error",
                    "error_description": "Could not delete hosted passwords agent",
                })),
            )
        })?;

    // NO_CONTENT whether or not a row existed: delete is idempotent so a CLI
    // revoke that runs after the row is already gone still succeeds.
    Ok(axum::http::StatusCode::NO_CONTENT)
}

impl OAuthAuthState {
    /// Escape a value for inclusion in a quoted-string auth parameter (e.g. error_description="...").
    ///
    /// We keep this intentionally conservative: remove newlines and escape quotes/backslashes to
    /// avoid producing invalid headers.
    fn escape_www_auth_value(value: &str) -> String {
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(['\r', '\n'], " ")
    }

    fn build_www_authenticate(error: &str, error_description: &str, server_host: &str) -> String {
        let server_host = server_host.trim_end_matches('/');
        format!(
            r#"Bearer realm="{}", resource_metadata="{}/.well-known/oauth-protected-resource", scope="api", error="{}", error_description="{}""#,
            MCP_AUTH_REALM,
            server_host,
            Self::escape_www_auth_value(error),
            Self::escape_www_auth_value(error_description)
        )
    }

    /// Build a 401 Unauthorized response with WWW-Authenticate header.
    ///
    /// Per RFC 9728 and the MCP OAuth spec, the WWW-Authenticate header must include
    /// `resource_metadata` pointing to the OAuth protected resource metadata endpoint.
    /// This allows clients like Claude Code to automatically discover and initiate OAuth flow.
    fn unauthorized_response(
        &self,
        error: &str,
        error_description: &str,
    ) -> axum::response::Response {
        let www_authenticate =
            Self::build_www_authenticate(error, error_description, &self.oauth_state.server_host);

        (
            axum::http::StatusCode::UNAUTHORIZED,
            [(axum::http::header::WWW_AUTHENTICATE, www_authenticate)],
            axum::Json(serde_json::json!({
                "error": error,
                "error_description": error_description
            })),
        )
            .into_response()
    }

    fn upstream_reauth_required_response(
        &self,
        error_description: &str,
        reauth_reason: &str,
    ) -> axum::response::Response {
        Self::upstream_reauth_required_response_for_server(
            error_description,
            reauth_reason,
            &self.oauth_state.server_host,
        )
    }

    fn upstream_reauth_required_response_for_server(
        error_description: &str,
        reauth_reason: &str,
        server_host: &str,
    ) -> axum::response::Response {
        let www_authenticate =
            Self::build_www_authenticate("invalid_token", error_description, server_host);

        (
            axum::http::StatusCode::UNAUTHORIZED,
            [
                (axum::http::header::WWW_AUTHENTICATE, www_authenticate),
                (
                    axum::http::HeaderName::from_static(REAUTH_REQUIRED_HEADER),
                    "true".to_string(),
                ),
                (
                    axum::http::HeaderName::from_static(REAUTH_REASON_HEADER),
                    reauth_reason.to_string(),
                ),
            ],
            axum::Json(serde_json::json!({
                "error": "invalid_token",
                "error_description": error_description,
                "reauth_required": true,
                "reauth_reason": reauth_reason,
            })),
        )
            .into_response()
    }
}

/// Extract bearer token from Authorization header (case-insensitive scheme per RFC 6750)
fn extract_bearer_token(req: &axum::http::Request<axum::body::Body>) -> Option<&str> {
    req.headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            // Case-insensitive "Bearer " prefix per RFC 6750
            let (scheme, token) = v.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(token.trim())
            } else {
                None
            }
        })
        .filter(|v| !v.is_empty())
}

fn build_mcp_allowed_hosts(configured_urls: &[&str]) -> Vec<String> {
    let mut allowed = Vec::from([
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ]);

    for value in configured_urls {
        let Ok(uri) = value.trim().parse::<axum::http::Uri>() else {
            continue;
        };
        let Some(authority) = uri.authority() else {
            continue;
        };

        push_unique_allowed_host(&mut allowed, authority.as_str());
        if authority.port_u16().is_some() {
            push_unique_allowed_host(&mut allowed, authority.host());
        }
    }

    allowed
}

/// Path of the streamable-HTTP MCP endpoint.
const MCP_ENDPOINT_PATH: &str = "/mcp";

/// Public website shared by browser redirects and Employee server metadata.
const SEREN_WEBSITE_URL: &str = "https://serendb.com";

fn streamable_http_config(
    allowed_hosts: Vec<String>,
    cancellation_token: tokio_util::sync::CancellationToken,
) -> rmcp::transport::streamable_http_server::StreamableHttpServerConfig {
    let mut config = rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts);
    config.sse_keep_alive = Some(std::time::Duration::from_secs(15));
    // Retry hints are irrelevant without a resumable standalone stream.
    config.sse_retry = None;
    config.legacy_session_mode = false;
    config.cancellation_token = cancellation_token;
    config
}

/// Match the method rejection returned by the sessionless RMCP transport.
fn mcp_method_not_allowed() -> axum::response::Response {
    axum::response::Response::builder()
        .status(axum::http::StatusCode::METHOD_NOT_ALLOWED)
        .header(axum::http::header::ALLOW, "POST")
        .body(axum::body::Body::from("Method Not Allowed"))
        .expect("valid method-not-allowed response")
}

/// Send browsers to the Employee website (or MCP docs) before credential validation.
/// Reject unsupported MCP stream methods without changing the transport response.
async fn reject_unsupported_mcp_methods(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_stream_method = matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::DELETE
    );
    let path = req.uri().path();
    let page_slug = managed_agent::managed_agent_page_slug_from_path(path);
    let is_mcp_path = path == MCP_ENDPOINT_PATH || page_slug.is_some();
    if is_mcp_path
        && matches!(
            *req.method(),
            axum::http::Method::GET | axum::http::Method::HEAD
        )
        && accepts_browser_page(req.headers())
    {
        let location = match page_slug {
            Some(slug) => format!("{SEREN_WEBSITE_URL}/{slug}#mcp"),
            None => "/".to_string(),
        };
        return axum::response::Response::builder()
            .status(axum::http::StatusCode::SEE_OTHER)
            .header(axum::http::header::LOCATION, location)
            .header(axum::http::header::VARY, "Accept")
            .body(axum::body::Body::empty())
            .expect("valid browser redirect response");
    }
    if is_stream_method && is_mcp_path {
        tracing::debug!(
            event = "mcp_stream_method_rejected",
            method = %req.method(),
            "Rejected sessionless-transport method before authentication"
        );
        return mcp_method_not_allowed();
    }
    next.run(req).await
}

/// Follow the browser Accept-list rule, with event streams taking precedence.
fn accepts_browser_page(headers: &axum::http::HeaderMap) -> bool {
    let mut browser = false;
    for value in headers.get_all(axum::http::header::ACCEPT) {
        let Ok(value) = value.to_str() else {
            return false;
        };
        for entry in value.split(',') {
            let media_type = entry.split(';').next().unwrap_or_default().trim();
            if media_type.eq_ignore_ascii_case("text/event-stream") {
                return false;
            }
            browser |= media_type.eq_ignore_ascii_case("text/html") || media_type == "*/*";
        }
    }
    browser
}

fn push_unique_allowed_host(allowed: &mut Vec<String>, host: &str) {
    if host.is_empty() || allowed.iter().any(|existing| existing == host) {
        return;
    }
    allowed.push(host.to_string());
}

/// Seren API key prefix - all Seren API keys start with this.
const SEREN_API_KEY_PREFIX: &str = "seren_";

/// API key validation cache TTL in seconds (5 minutes, similar to Neon's approach).
const API_KEY_CACHE_TTL_SECS: u64 = 300;

/// Maximum number of cached API key validations.
const API_KEY_CACHE_SIZE: usize = 1_000;

/// Maximum attempts for transient API-key validation failures.
const API_KEY_VALIDATION_MAX_ATTEMPTS: usize = 3;

/// Initial retry delay for transient API-key validation failures.
const API_KEY_VALIDATION_RETRY_DELAY_MS: u64 = 100;

/// OAuth bearer -> upstream token-lookup cache TTL in seconds.
///
/// Deliberately short (unlike the 5-minute API-key cache): the cached record carries the
/// upstream token vault entry and governs session revocation, so it must stay fresh. The TTL
/// only needs to outlast a transient token-store blip, not an extended outage. A bearer
/// validated within this window still authenticates when the store then returns an error,
/// mirroring how the API-key path survives an upstream blip.
const OAUTH_TOKEN_CACHE_TTL_SECS: u64 = 60;

/// Maximum number of cached OAuth token-hash lookups.
const OAUTH_TOKEN_CACHE_SIZE: usize = 1_000;

/// Maximum attempts for a transient OAuth token-store lookup (one retry after the first try).
const OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS: usize = 2;

/// Initial retry delay for transient OAuth token-store lookup failures.
const OAUTH_TOKEN_LOOKUP_RETRY_DELAY_MS: u64 = 100;

/// Per-attempt token-store lookup timeout; two stalled attempts plus backoff take at most 4.1 seconds.
const OAUTH_TOKEN_LOOKUP_TIMEOUT_SECS: u64 = 2;

/// `Retry-After` seconds advertised on the 503 when a token-store lookup genuinely fails, so
/// clients can distinguish a transient outage from a bad token.
const OAUTH_TOKEN_LOOKUP_RETRY_AFTER_SECS: u64 = 5;

/// Cached API key validation result with expiry timestamp.
#[derive(Clone)]
struct CachedApiKeyValidation {
    user_info: seren::DataResponseUserMeData,
    expires_at: std::time::Instant,
}

/// Per-pod cache of OAuth token-hash lookups, shared by the request check and `/revoke`.
pub(crate) type OAuthTokenCache = Arc<Mutex<LruCache<String, CachedRefreshTokenLookup>>>;

/// Cached OAuth token-hash lookup result with expiry timestamp.
///
/// Mirrors [`CachedApiKeyValidation`]: only *successful* lookups are cached, keyed by the
/// refresh-token hash, so a transient token-store error does not zero out a recently
/// validated OAuth bearer.
#[derive(Clone)]
pub(crate) struct CachedRefreshTokenLookup {
    refresh_token: oauth::store::RefreshToken,
    expires_at: tokio::time::Instant,
}

/// Outcome of a resilient OAuth token-store lookup.
///
/// Mirrors [`ApiKeyValidationError`]: a genuinely missing/revoked token (`NotFound`) is the
/// analogue of `InvalidToken` and must surface as `401 invalid_token`; a store failure
/// (`Upstream`) is the analogue of `UpstreamError` and must surface as `503` with `Retry-After`.
#[derive(Debug, PartialEq, Eq)]
enum OAuthTokenLookupError {
    /// The token store returned no row: the session is revoked or unknown.
    NotFound,
    /// The token store failed (permanent error, or transient error or timeout after its retry),
    /// with no fresh cache entry.
    Upstream,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SerenRequestCredential {
    UserSession,
    UserApiKey {
        api_key_id: Option<Uuid>,
        api_key_scopes: Option<Vec<String>>,
    },
    AgentApiKey {
        api_key_id: Option<Uuid>,
        agent_identity_id: Option<Uuid>,
    },
    ApiKey {
        api_key_id: Option<Uuid>,
    },
}

impl SerenRequestCredential {
    fn from_user_me(user_info: &seren::DataResponseUserMeData) -> Self {
        match user_info.api_key_type.as_ref() {
            Some(seren::ApiKeyType::User) => Self::UserApiKey {
                api_key_id: user_info.api_key_id,
                api_key_scopes: user_info.api_key_scopes.clone(),
            },
            Some(seren::ApiKeyType::Agent) => Self::AgentApiKey {
                api_key_id: user_info.api_key_id,
                agent_identity_id: user_info.agent_identity_id,
            },
            None => Self::ApiKey {
                api_key_id: user_info.api_key_id,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SerenRequestAuthContext {
    pub user_id: Uuid,
    pub email: Option<String>,
    pub credential: SerenRequestCredential,
}

#[derive(Debug)]
enum ApiKeyValidationError {
    InvalidToken,
    UpstreamError {
        status: Option<axum::http::StatusCode>,
    },
}

#[derive(Debug, Clone)]
struct ResolvedOAuthIdentity {
    user_id: uuid::Uuid,
    client_id: String,
    email: Option<String>,
    refresh_token_hash: Option<String>,
}

/// Check if a token is a Seren API key (starts with "seren_" prefix).
fn is_seren_api_key(token: &str) -> bool {
    token.starts_with(SEREN_API_KEY_PREFIX)
}

/// Validate an API key against the Seren API by calling /auth/me.
/// Uses an LRU cache with 5-minute TTL to avoid redundant API calls.
/// Returns the user info if the API key is valid, None otherwise.
async fn validate_api_key_cached(
    api_base_url: &str,
    api_key: &str,
    cache: &Arc<Mutex<LruCache<String, CachedApiKeyValidation>>>,
    circuit_breaker: &Arc<oauth::circuit_breaker::OAuthCircuitBreaker>,
) -> Result<seren::DataResponseUserMeData, ApiKeyValidationError> {
    // Check cache first
    {
        let mut cache_guard = cache.lock().await;
        if let Some(cached) = cache_guard.get(api_key) {
            if cached.expires_at > std::time::Instant::now() {
                tracing::debug!(
                    event = "api_key_cache_hit",
                    user_id = %cached.user_info.id,
                    "API key validation served from cache"
                );
                return Ok(cached.user_info.clone());
            }
            // Expired entry - remove it
            cache_guard.pop(api_key);
            tracing::debug!(
                event = "api_key_cache_expired",
                "Cached API key validation expired"
            );
        }
    }

    // Cache miss - validate against backend
    let user_info =
        validate_api_key_uncached_with_retry(api_base_url, api_key, circuit_breaker).await?;

    // Store in cache
    {
        let mut cache_guard = cache.lock().await;
        cache_guard.put(
            api_key.to_string(),
            CachedApiKeyValidation {
                user_info: user_info.clone(),
                expires_at: std::time::Instant::now()
                    + std::time::Duration::from_secs(API_KEY_CACHE_TTL_SECS),
            },
        );
        tracing::debug!(
            event = "api_key_cache_miss",
            user_id = %user_info.id,
            ttl_secs = API_KEY_CACHE_TTL_SECS,
            "API key validated and cached"
        );
    }

    Ok(user_info)
}

/// Validate an API key against the Seren API with retry/backoff for transient failures.
async fn validate_api_key_uncached_with_retry(
    api_base_url: &str,
    api_key: &str,
    circuit_breaker: &Arc<oauth::circuit_breaker::OAuthCircuitBreaker>,
) -> Result<seren::DataResponseUserMeData, ApiKeyValidationError> {
    if !circuit_breaker.is_call_permitted() {
        tracing::warn!(
            event = "api_key_validation_circuit_open",
            "Skipping API key validation because upstream auth circuit is open"
        );
        return Err(ApiKeyValidationError::UpstreamError { status: None });
    }

    let mut last_status = None;
    for attempt in 1..=API_KEY_VALIDATION_MAX_ATTEMPTS {
        match validate_api_key_uncached(api_base_url, api_key).await {
            Ok(user_info) => {
                circuit_breaker.record_success();
                return Ok(user_info);
            }
            Err(ApiKeyValidationError::InvalidToken) => {
                return Err(ApiKeyValidationError::InvalidToken);
            }
            Err(ApiKeyValidationError::UpstreamError { status }) => {
                last_status = status;
                if attempt == API_KEY_VALIDATION_MAX_ATTEMPTS {
                    break;
                }

                tracing::warn!(
                    event = "api_key_validation_retry",
                    attempt,
                    max_attempts = API_KEY_VALIDATION_MAX_ATTEMPTS,
                    status = ?status,
                    "API key validation hit a transient upstream error; retrying"
                );
                let delay_ms = API_KEY_VALIDATION_RETRY_DELAY_MS.saturating_mul(attempt as u64);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
        }
    }

    circuit_breaker.record_failure();
    Err(ApiKeyValidationError::UpstreamError {
        status: last_status,
    })
}

/// Validate an API key against the Seren API by calling /auth/me (uncached).
async fn validate_api_key_uncached(
    api_base_url: &str,
    api_key: &str,
) -> Result<seren::DataResponseUserMeData, ApiKeyValidationError> {
    // Build HTTP client with the API key as bearer token
    let mut headers = reqwest::header::HeaderMap::new();
    let auth_value = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", api_key))
        .map_err(|_| ApiKeyValidationError::InvalidToken)?;
    headers.insert(reqwest::header::AUTHORIZATION, auth_value);

    let http_client = reqwest::Client::builder()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(10))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| ApiKeyValidationError::UpstreamError { status: e.status() })?;

    let api_client = seren::Client::new_with_client(api_base_url, http_client);

    match api_client.get_current_user().await {
        Ok(response) => Ok(response.into_inner().data),
        Err(e) => {
            let status = e.status();
            match status {
                Some(axum::http::StatusCode::UNAUTHORIZED)
                | Some(axum::http::StatusCode::FORBIDDEN) => {
                    Err(ApiKeyValidationError::InvalidToken)
                }
                _ => Err(ApiKeyValidationError::UpstreamError { status }),
            }
        }
    }
}

/// Build the 503 response returned when an OAuth token-store lookup genuinely fails outside the
/// resilience window. Carries a `Retry-After` header so a client can distinguish a transient
/// token-store outage from an invalid bearer (which returns `401 invalid_token` instead).
fn token_lookup_unavailable_response() -> axum::response::Response {
    let mut response = (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": "server_error",
            "error_description": "Token lookup failed",
        })),
    )
        .into_response();
    let retry_after =
        axum::http::HeaderValue::from_str(&OAUTH_TOKEN_LOOKUP_RETRY_AFTER_SECS.to_string())
            .expect("numeric retry delay is a valid header value");
    response
        .headers_mut()
        .insert(axum::http::header::RETRY_AFTER, retry_after);
    response
}

/// Store a successful token-hash lookup in the resilience cache (keyed by the refresh-token hash).
/// Only SHA-256 token hashes key the cache: a legacy record still keyed by its plaintext refresh
/// token is never retained.
async fn cache_refresh_token_lookup(
    cache: &Arc<Mutex<LruCache<String, CachedRefreshTokenLookup>>>,
    token_hash: &str,
    refresh_token: &oauth::store::RefreshToken,
) {
    let maximum_ttl = std::time::Duration::from_secs(OAUTH_TOKEN_CACHE_TTL_SECS);
    let ttl = refresh_token
        .expires_at
        .map(|expiry| {
            std::time::Duration::try_from(expiry.duration_since(jiff::Timestamp::now()))
                .unwrap_or_default()
                .min(maximum_ttl)
        })
        .unwrap_or(maximum_ttl);
    let mut cache_guard = cache.lock().await;
    if ttl.is_zero() || !oauth::store::TokenStore::looks_like_sha256_hex(token_hash) {
        cache_guard.pop(token_hash);
        return;
    }
    cache_guard.put(
        token_hash.to_string(),
        CachedRefreshTokenLookup {
            refresh_token: refresh_token.clone(),
            expires_at: tokio::time::Instant::now() + ttl,
        },
    );
}

/// Classify transient failures at the database boundary; configuration and decoding faults do not retry.
fn retryable_token_store_error(error: &crate::error::McpError) -> bool {
    match error {
        crate::error::McpError::Database(
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::WorkerCrashed,
        ) => true,
        crate::error::McpError::Database(sqlx::Error::Database(error)) => {
            error.code().as_deref().is_some_and(|code| {
                code.starts_with("08")
                    || matches!(
                        code,
                        "40001" | "40P01" | "53300" | "57P01" | "57P02" | "57P03"
                    )
            })
        }
        _ => false,
    }
}

/// Look up an upstream refresh token through the token-store circuit breaker with bounded, retried
/// store calls. Mirrors [`validate_api_key_uncached_with_retry`]: the breaker gates the call, each
/// attempt is timeout-bounded (so a stalled store cannot hang the request), a transient store
/// error or timeout retries once after a delay, and a genuine "no row" short-circuits as
/// `NotFound` (never retried, never cached). Any answer from the store records a breaker success;
/// only exhausted transient failures record a breaker failure, so a permanent fault in one record
/// or configuration returns `Upstream` without opening the breaker for every other session.
async fn lookup_refresh_token_with_retry<F, Fut>(
    circuit_breaker: &Arc<oauth::circuit_breaker::OAuthCircuitBreaker>,
    lookup: F,
) -> std::result::Result<oauth::store::RefreshToken, OAuthTokenLookupError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = crate::error::Result<Option<oauth::store::RefreshToken>>>,
{
    if !circuit_breaker.is_call_permitted() {
        tracing::warn!(
            event = "oauth_token_lookup_circuit_open",
            "Skipping OAuth token lookup because the token-store circuit is open"
        );
        return Err(OAuthTokenLookupError::Upstream);
    }

    let attempt_timeout = std::time::Duration::from_secs(OAUTH_TOKEN_LOOKUP_TIMEOUT_SECS);
    for attempt in 1..=OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS {
        match tokio::time::timeout(attempt_timeout, lookup()).await {
            Ok(Ok(Some(refresh_token))) => {
                circuit_breaker.record_success();
                if refresh_token
                    .expires_at
                    .is_some_and(|expiry| expiry <= jiff::Timestamp::now())
                {
                    return Err(OAuthTokenLookupError::NotFound);
                }
                return Ok(refresh_token);
            }
            Ok(Ok(None)) => {
                // Genuine "no such token" (revoked/unknown): the store answered, so this is a
                // breaker success; do not retry, and let the caller return 401.
                circuit_breaker.record_success();
                return Err(OAuthTokenLookupError::NotFound);
            }
            Ok(Err(e)) if !retryable_token_store_error(&e) => {
                tracing::error!(error = %e, "OAuth token store lookup failed permanently");
                return Err(OAuthTokenLookupError::Upstream);
            }
            Ok(Err(e)) => {
                if attempt == OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS {
                    tracing::error!(error = %e, "OAuth token store lookup failed");
                    break;
                }
                tracing::warn!(
                    event = "oauth_token_lookup_retry",
                    attempt,
                    max_attempts = OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS,
                    error = %e,
                    "OAuth token lookup hit a transient store error; retrying"
                );
                let delay_ms = OAUTH_TOKEN_LOOKUP_RETRY_DELAY_MS.saturating_mul(attempt as u64);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            Err(_elapsed) => {
                if attempt == OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS {
                    tracing::error!(
                        timeout_secs = OAUTH_TOKEN_LOOKUP_TIMEOUT_SECS,
                        "OAuth token store lookup timed out"
                    );
                    break;
                }
                tracing::warn!(
                    event = "oauth_token_lookup_timeout",
                    attempt,
                    max_attempts = OAUTH_TOKEN_LOOKUP_MAX_ATTEMPTS,
                    timeout_secs = OAUTH_TOKEN_LOOKUP_TIMEOUT_SECS,
                    "OAuth token lookup timed out; retrying"
                );
                let delay_ms = OAUTH_TOKEN_LOOKUP_RETRY_DELAY_MS.saturating_mul(attempt as u64);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
        }
    }

    circuit_breaker.record_failure();
    Err(OAuthTokenLookupError::Upstream)
}

/// Look up an upstream refresh token by hash with a short-TTL read-through cache in front of the
/// resilient store call. Mirrors [`validate_api_key_cached`]: a live cache hit short-circuits the
/// store entirely (so a token-store blip cannot zero out a recently validated bearer), a cache
/// miss validates through [`lookup_refresh_token_with_retry`], and only successful lookups are
/// cached.
async fn lookup_refresh_token_by_hash_cached<F, Fut>(
    cache: &Arc<Mutex<LruCache<String, CachedRefreshTokenLookup>>>,
    circuit_breaker: &Arc<oauth::circuit_breaker::OAuthCircuitBreaker>,
    token_hash: &str,
    lookup: F,
) -> std::result::Result<oauth::store::RefreshToken, OAuthTokenLookupError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = crate::error::Result<Option<oauth::store::RefreshToken>>>,
{
    // Check cache first: a live entry authenticates the bearer even while the store is down.
    {
        let mut cache_guard = cache.lock().await;
        if let Some(cached) = cache_guard.get(token_hash) {
            if cached.expires_at > tokio::time::Instant::now()
                && cached
                    .refresh_token
                    .expires_at
                    .is_none_or(|expiry| expiry > jiff::Timestamp::now())
            {
                tracing::debug!(
                    event = "oauth_token_cache_hit",
                    "OAuth token lookup served from cache"
                );
                return Ok(cached.refresh_token.clone());
            }
            cache_guard.pop(token_hash);
            tracing::debug!(
                event = "oauth_token_cache_expired",
                "Cached OAuth token lookup expired"
            );
        }
    }

    let refresh_token = lookup_refresh_token_with_retry(circuit_breaker, lookup).await?;
    cache_refresh_token_lookup(cache, token_hash, &refresh_token).await;
    tracing::debug!(
        event = "oauth_token_cache_miss",
        ttl_secs = OAUTH_TOKEN_CACHE_TTL_SECS,
        "OAuth token validated and cached"
    );
    Ok(refresh_token)
}

/// Simple token auth middleware (for start:http mode)
async fn require_simple_auth(
    axum::extract::State(state): axum::extract::State<SimpleAuthState>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use subtle::ConstantTimeEq;

    let token = extract_bearer_token(&req);

    // Avoid token-dependent timing in the auth comparison.
    let authorized = match token {
        Some(token) => bool::from(token.as_bytes().ct_eq(state.token.as_bytes())),
        None => false,
    };
    if !authorized {
        return (axum::http::StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    next.run(req).await
}

/// OAuth token validation middleware (for start:server mode)
///
/// Validates MCP-issued JWTs and looks up upstream tokens for API calls.
/// MCP tokens are issued by this server and signed with HS256.
/// Upstream tokens (for backend API calls) are stored server-side and never exposed to clients.
async fn require_oauth_auth(
    state: axum::extract::State<OAuthAuthState>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let page_slug =
        managed_agent::managed_agent_page_slug_from_path(req.uri().path()).map(str::to_string);
    let server_host = state.oauth_state.server_host.clone();
    let mut response = authenticate_oauth_request(state, req, next).await;
    // An Employee's address points its challenge at her own resource metadata.
    if let Some(slug) = page_slug
        && response.status() == axum::http::StatusCode::UNAUTHORIZED
    {
        let server_host = server_host.trim_end_matches('/');
        let shared =
            format!(r#"resource_metadata="{server_host}/.well-known/oauth-protected-resource""#);
        let own = format!(
            r#"resource_metadata="{server_host}/.well-known/oauth-protected-resource{}{slug}""#,
            managed_agent::MANAGED_AGENT_PATH_PREFIX
        );
        if let Some(challenge) = response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.replace(&shared, &own))
            && let Ok(value) = axum::http::HeaderValue::from_str(&challenge)
        {
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
    }
    response
}

async fn authenticate_oauth_request(
    axum::extract::State(state): axum::extract::State<OAuthAuthState>,
    mut req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    tracing::debug!(
        event = "oauth_auth_start",
        method = %method,
        uri = %uri,
        "Starting OAuth authentication"
    );

    // Identity headers are owned by this middleware, not by callers.
    {
        let headers = req.headers_mut();
        headers.remove(axum::http::header::HeaderName::from_static("x-user-id"));
        headers.remove(axum::http::header::HeaderName::from_static("x-user-email"));
    }

    let token = extract_bearer_token(&req).map(|t| t.to_string());

    let resolved_auth = if let Some(token) = token {
        // Check if this is a Seren API key (starts with "seren_" prefix).
        // API keys can be used directly against the hosted MCP without going through OAuth flow.
        if is_seren_api_key(&token) {
            tracing::debug!(
                event = "oauth_auth_api_key_detected",
                method = %method,
                uri = %uri,
                "Seren API key detected, using API key authentication"
            );

            // Validate the API key against Seren API (with caching)
            match validate_api_key_cached(
                &state.oauth_state.upstream_api_base_url,
                &token,
                &state.api_key_cache,
                &state.oauth_state.circuit_breaker,
            )
            .await
            {
                Ok(user_info) => {
                    tracing::info!(
                        event = "oauth_auth_api_key_valid",
                        user_id = %user_info.id,
                        "API key authentication successful"
                    );

                    // Inject the API key directly as the upstream token
                    if let Ok(v) = axum::http::HeaderValue::from_str(&format!("Bearer {}", token)) {
                        req.headers_mut()
                            .insert(axum::http::header::AUTHORIZATION, v);
                    }

                    // Inject user metadata headers
                    if let Ok(v) = axum::http::HeaderValue::from_str(&user_info.id.to_string()) {
                        req.headers_mut()
                            .insert(axum::http::header::HeaderName::from_static("x-user-id"), v);
                    }
                    if let Ok(v) = axum::http::HeaderValue::from_str(&user_info.email) {
                        req.headers_mut().insert(
                            axum::http::header::HeaderName::from_static("x-user-email"),
                            v,
                        );
                    }

                    req.extensions_mut().insert(SerenRequestAuthContext {
                        user_id: user_info.id,
                        email: Some(user_info.email.to_string()),
                        credential: SerenRequestCredential::from_user_me(&user_info),
                    });

                    let response = next.run(req).await;

                    let response_status = response.status();
                    if response_status.is_server_error() {
                        tracing::error!(
                            event = "oauth_auth_api_key_response_error",
                            method = %method,
                            uri = %uri,
                            status = %response_status,
                            user_id = %user_info.id,
                            "Handler returned server error after API key auth"
                        );
                    } else {
                        tracing::debug!(
                            event = "oauth_auth_api_key_response",
                            method = %method,
                            uri = %uri,
                            status = %response_status,
                            "API key authenticated request completed"
                        );
                    }

                    return response;
                }
                Err(ApiKeyValidationError::InvalidToken) => {
                    tracing::warn!(
                        event = "oauth_auth_api_key_invalid",
                        method = %method,
                        uri = %uri,
                        "API key validation failed"
                    );
                    return state
                        .unauthorized_response("invalid_token", "Invalid API key or token");
                }
                Err(ApiKeyValidationError::UpstreamError { status }) => {
                    tracing::warn!(
                        event = "oauth_auth_api_key_upstream_error",
                        method = %method,
                        uri = %uri,
                        status = ?status,
                        "API key validation failed due to upstream error"
                    );
                    return (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "error": "server_error",
                            "error_description": "Authentication backend unavailable",
                        })),
                    )
                        .into_response();
                }
            }
        }

        // Token looks like a JWT - validate MCP-issued JWT (signed by this server with HS256)
        tracing::debug!(
            event = "oauth_auth_validating_mcp_jwt",
            "Validating MCP-issued JWT"
        );

        let claims = match state.oauth_state.jwt_signer.validate_access_token(&token) {
            Ok(claims) => {
                tracing::debug!(
                    event = "oauth_auth_jwt_valid",
                    user_id = %claims.sub,
                    client_id = %claims.client_id,
                    scope = %claims.scope,
                    "MCP JWT validated successfully"
                );
                claims
            }
            Err(e) => {
                tracing::debug!(
                    event = "oauth_auth_jwt_invalid",
                    error = %e,
                    "MCP JWT validation failed"
                );
                return state.unauthorized_response("invalid_token", "Token is invalid or expired");
            }
        };

        let user_id = match claims.user_id() {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(
                    event = "oauth_auth_invalid_user_id",
                    sub = %claims.sub,
                    error = %e,
                    "Invalid user_id in JWT claims"
                );
                return state.unauthorized_response("invalid_token", "Invalid user_id in token");
            }
        };

        ResolvedOAuthIdentity {
            user_id,
            client_id: claims.client_id,
            email: claims.email,
            refresh_token_hash: claims.rth,
        }
    } else {
        tracing::warn!(
            event = "oauth_auth_no_token",
            method = %method,
            uri = %uri,
            "No bearer token found in request"
        );
        return state.unauthorized_response("unauthorized", "Bearer token required");
    };

    let user_id = resolved_auth.user_id;
    let user_id_text = user_id.to_string();
    let client_id_value = resolved_auth.client_id.clone();
    let client_id = Some(client_id_value.clone());

    // Look up upstream token for API calls (server-side only, never exposed to client).
    // New tokens include an `rth` (refresh_token_hash) claim that links directly to
    // their upstream token vault. Legacy tokens without `rth` fall back to user/client lookup.
    let mut refresh_token = match &resolved_auth.refresh_token_hash {
        Some(token_hash) => {
            // New path: lookup by the JWT's embedded refresh_token_hash. Goes through a
            // short-TTL cache + circuit breaker + bounded retry so a transient token-store
            // blip cannot turn a recently validated bearer into a 503 (parity with API keys).
            match lookup_refresh_token_by_hash_cached(
                &state.oauth_token_cache,
                &state.token_store_circuit_breaker,
                token_hash,
                || state.store.get_refresh_token_by_hash(token_hash),
            )
            .await
            {
                Ok(refresh_token) => {
                    tracing::debug!(
                        event = "oauth_auth_upstream_token_found_by_hash",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        token_hash = %token_hash,
                        "Found upstream token via JWT rth claim"
                    );
                    refresh_token
                }
                Err(OAuthTokenLookupError::NotFound) => {
                    tracing::warn!(
                        event = "oauth_auth_no_upstream_token_for_hash",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        token_hash = %token_hash,
                        "No upstream token found for JWT rth claim - session may have been revoked"
                    );
                    return state.unauthorized_response(
                        "invalid_token",
                        "Session has been revoked or expired (re-authentication required)",
                    );
                }
                Err(OAuthTokenLookupError::Upstream) => {
                    tracing::error!(
                        event = "oauth_auth_upstream_token_hash_error",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        token_hash = %token_hash,
                        "Failed to look up upstream token by hash"
                    );
                    return token_lookup_unavailable_response();
                }
            }
        }
        None => {
            // Legacy fallback: tokens without rth claim use user/client lookup
            // This returns the most recent token, which may not be this session's token
            // if the user has multiple concurrent sessions.
            tracing::debug!(
                event = "oauth_auth_legacy_token_lookup",
                user_id = %user_id,
                client_id = %client_id_value,
                "JWT missing rth claim, using legacy user/client lookup"
            );
            // Legacy lookup is keyed by (user_id, client_id), so it cannot read the hash cache
            // up front, but it still gets the breaker + bounded retry, and primes the hash
            // cache on success so subsequent rth-path requests stay resilient.
            match lookup_refresh_token_with_retry(&state.token_store_circuit_breaker, || {
                state
                    .store
                    .get_refresh_token_by_user_client(user_id, &client_id_value)
            })
            .await
            {
                Ok(refresh_token) => {
                    tracing::debug!(
                        event = "oauth_auth_upstream_token_found",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        "Found upstream token for API calls (legacy path)"
                    );
                    cache_refresh_token_lookup(
                        &state.oauth_token_cache,
                        &refresh_token.token_hash,
                        &refresh_token,
                    )
                    .await;
                    refresh_token
                }
                Err(OAuthTokenLookupError::NotFound) => {
                    tracing::warn!(
                        event = "oauth_auth_no_upstream_token",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        "No upstream token found - user may need to re-authenticate"
                    );
                    return state.unauthorized_response(
                        "invalid_token",
                        "No active session found for this token (re-authentication required)",
                    );
                }
                Err(OAuthTokenLookupError::Upstream) => {
                    tracing::error!(
                        event = "oauth_auth_upstream_token_error",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        "Failed to look up upstream token"
                    );
                    return token_lookup_unavailable_response();
                }
            }
        }
    };

    // Ensure the upstream access token is fresh for backend API calls.
    let refresh_window = jiff::SignedDuration::from_secs(60);

    if refresh_token.upstream_expires_at <= jiff::Timestamp::now() + refresh_window {
        let refresh_token_hash = refresh_token.token_hash.clone();

        // Refresh can race across concurrent requests; serialize per refresh_token_hash
        // so concurrent sessions for the same (user_id, client_id) don't trample each other.
        let lock_key: i64 = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(refresh_token_hash.as_bytes());
            let digest = h.finalize();
            i64::from_le_bytes(digest[..8].try_into().expect("sha256 is 32 bytes"))
        };

        let mut lock_conn = match state.store.pool().acquire().await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!(
                    event = "oauth_auth_refresh_lock_acquire_failed",
                    user_id = %user_id,
                    client_id = %client_id_value,
                    error = %e,
                    "Failed to acquire database connection for refresh lock"
                );
                return (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({
                        "error": "server_error",
                        "error_description": "Token refresh temporarily unavailable",
                    })),
                )
                    .into_response();
            }
        };

        if let Err(e) = sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(lock_key)
            .execute(&mut *lock_conn)
            .await
        {
            tracing::warn!(
                event = "oauth_auth_refresh_lock_failed",
                user_id = %user_id,
                client_id = %client_id_value,
                error = %e,
                "Failed to acquire refresh lock"
            );
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({
                    "error": "server_error",
                    "error_description": "Token refresh temporarily unavailable",
                })),
            )
                .into_response();
        }

        let mut lock_result: Option<axum::response::Response> = None;

        // Re-fetch the latest token under the lock (another request may have refreshed it).
        // Bypasses the read cache on purpose (we need the authoritative latest record here),
        // but still gets the breaker + bounded retry, and refreshes the cache on success.
        match lookup_refresh_token_with_retry(&state.token_store_circuit_breaker, || {
            state.store.get_refresh_token_by_hash(&refresh_token_hash)
        })
        .await
        {
            Ok(latest) => {
                cache_refresh_token_lookup(&state.oauth_token_cache, &refresh_token_hash, &latest)
                    .await;
                refresh_token = latest;
            }
            Err(OAuthTokenLookupError::NotFound) => {
                lock_result = Some(state.unauthorized_response(
                    "invalid_token",
                    "No active session found for this token (re-authentication required)",
                ));
            }
            Err(OAuthTokenLookupError::Upstream) => {
                tracing::error!(
                    event = "oauth_auth_upstream_token_error",
                    user_id = %user_id,
                    client_id = %client_id_value,
                    "Failed to look up upstream token"
                );
                lock_result = Some(token_lookup_unavailable_response());
            }
        }

        if lock_result.is_none()
            && refresh_token.upstream_expires_at <= jiff::Timestamp::now() + refresh_window
        {
            tracing::debug!(
                event = "oauth_auth_upstream_token_expired",
                user_id = %user_id,
                client_id = %client_id_value,
                "Upstream access token expired or near expiry; refreshing"
            );

            let upstream_refresh_token = match refresh_token.upstream_refresh_token.clone() {
                Some(token) => token,
                None => {
                    tracing::warn!(
                        event = "oauth_auth_missing_upstream_refresh_token",
                        user_id = %user_id,
                        client_id = %client_id_value,
                        "Missing upstream refresh token"
                    );
                    lock_result = Some(state.upstream_reauth_required_response(
                        "Upstream session cannot be refreshed (re-authentication required)",
                        REAUTH_REASON_REFRESH_TOKEN_MISSING,
                    ));
                    String::new()
                }
            };

            if lock_result.is_none() {
                let token_body = match crate::oauth::routes::exchange_upstream_token(
                    &state.oauth_state.http,
                    &state.oauth_state.upstream_api_base_url,
                    vec![
                        ("grant_type", "refresh_token"),
                        ("refresh_token", upstream_refresh_token.as_str()),
                        ("client_id", state.oauth_state.upstream_client_id.as_str()),
                    ],
                    &state.oauth_state.circuit_breaker,
                )
                .await
                {
                    Ok(body) => Some(body),
                    Err(crate::oauth::routes::OAuthError::InvalidGrant(_))
                    | Err(crate::oauth::routes::OAuthError::InvalidClient) => {
                        lock_result = Some(state.upstream_reauth_required_response(
                            "Upstream authorization expired (re-authentication required)",
                            REAUTH_REASON_AUTHORIZATION_EXPIRED,
                        ));
                        None
                    }
                    Err(e) => {
                        tracing::warn!(
                            event = "oauth_auth_upstream_refresh_failed",
                            user_id = %user_id,
                            client_id = %client_id_value,
                            error = ?e,
                            "Failed to refresh upstream token"
                        );
                        lock_result = Some(
                            (
                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                axum::Json(serde_json::json!({
                                    "error": "server_error",
                                    "error_description": "Upstream service temporarily unavailable",
                                })),
                            )
                                .into_response(),
                        );
                        None
                    }
                };

                if let Some(token_body) = token_body {
                    let crate::oauth::routes::UpstreamTokenResponse {
                        access_token: new_upstream_access_token,
                        expires_in,
                        refresh_token: new_upstream_refresh_token,
                        ..
                    } = token_body;

                    let refresh_now = jiff::Timestamp::now();
                    let new_upstream_expires_at =
                        refresh_now + jiff::SignedDuration::from_secs(expires_in.max(0));

                    match state
                        .store
                        .update_upstream_tokens(
                            &refresh_token.token_hash,
                            &new_upstream_access_token,
                            new_upstream_refresh_token.as_deref(),
                            new_upstream_expires_at,
                        )
                        .await
                    {
                        Ok(true) => {
                            tracing::debug!(
                                event = "oauth_auth_upstream_token_refreshed",
                                user_id = %user_id,
                                client_id = %client_id_value,
                                "Upstream token refreshed and persisted"
                            );
                            refresh_token.upstream_access_token = new_upstream_access_token;
                            refresh_token.upstream_expires_at = new_upstream_expires_at;
                            if new_upstream_refresh_token.is_some() {
                                refresh_token.upstream_refresh_token = new_upstream_refresh_token;
                            }
                            cache_refresh_token_lookup(
                                &state.oauth_token_cache,
                                &refresh_token_hash,
                                &refresh_token,
                            )
                            .await;
                        }
                        Ok(false) => {
                            tracing::warn!(
                                event = "oauth_auth_upstream_token_refresh_not_persisted",
                                user_id = %user_id,
                                client_id = %client_id_value,
                                "Refresh token record disappeared during refresh"
                            );
                            lock_result = Some(state.unauthorized_response(
                                "invalid_token",
                                "Session revoked (re-authentication required)",
                            ));
                        }
                        Err(e) => {
                            tracing::error!(
                                event = "oauth_auth_upstream_token_persist_error",
                                user_id = %user_id,
                                client_id = %client_id_value,
                                error = %e,
                                "Failed to persist refreshed upstream token"
                            );
                            lock_result = Some(state.upstream_reauth_required_response(
                                "Upstream session could not be saved (re-authentication required)",
                                REAUTH_REASON_TOKEN_PERSIST_FAILED,
                            ));
                        }
                    }
                }
            }
        }

        if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(lock_key)
            .execute(&mut *lock_conn)
            .await
        {
            tracing::warn!(
                event = "oauth_auth_refresh_unlock_failed",
                user_id = %user_id,
                client_id = %client_id_value,
                error = %e,
                "Failed to release refresh lock"
            );
        }

        if let Some(resp) = lock_result {
            state
                .oauth_token_cache
                .lock()
                .await
                .pop(&refresh_token_hash);
            return resp;
        }
    }

    // Sliding expiry: extend the server-side session without requiring client re-login.
    if let Some(expires_at) = refresh_token.expires_at {
        let now = jiff::Timestamp::now();
        let new_expires_at =
            now + jiff::SignedDuration::from_hours(oauth::store::REFRESH_TOKEN_TTL_HOURS);
        let renew_before = now
            + jiff::SignedDuration::from_hours(
                oauth::store::REFRESH_TOKEN_TTL_HOURS
                    - oauth::store::SLIDING_EXPIRY_RENEWAL_INTERVAL_HOURS,
            );

        if expires_at < renew_before {
            let store = state.store.clone();
            let token_hash = refresh_token.token_hash.clone();
            let user_id_for_log = user_id;
            let client_id_for_log = client_id_value.clone();
            tokio::spawn(async move {
                match store
                    .extend_refresh_token_expiry_if_needed(
                        &token_hash,
                        new_expires_at,
                        renew_before,
                    )
                    .await
                {
                    Ok(true) => tracing::debug!(
                        event = "refresh_token_extended",
                        user_id = %user_id_for_log,
                        client_id = %client_id_for_log,
                        "Extended refresh token expiry"
                    ),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(
                        event = "refresh_token_extend_error",
                        user_id = %user_id_for_log,
                        client_id = %client_id_for_log,
                        error = %e,
                        "Failed to extend refresh token expiry"
                    ),
                }
            });
        }
    }

    // Inject upstream token for API calls (backend expects upstream bearer token).
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!(
        "Bearer {}",
        refresh_token.upstream_access_token
    )) {
        req.headers_mut()
            .insert(axum::http::header::AUTHORIZATION, v);
    }

    // Inject user metadata from the resolved auth context.
    if let Ok(v) = axum::http::HeaderValue::from_str(&user_id_text) {
        req.headers_mut()
            .insert(axum::http::header::HeaderName::from_static("x-user-id"), v);
    }
    if let Some(ref email) = resolved_auth.email
        && let Ok(v) = axum::http::HeaderValue::from_str(email)
    {
        req.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-user-email"),
            v,
        );
    }
    req.extensions_mut().insert(SerenRequestAuthContext {
        user_id,
        email: resolved_auth.email.clone(),
        credential: SerenRequestCredential::UserSession,
    });

    // Look up client metadata for agent tracking
    if let Some(ref cid) = client_id
        && let Ok(Some(client)) = state.store.get_client(cid).await
    {
        // Inject agent metadata headers for downstream tracking
        if let Ok(v) = axum::http::HeaderValue::from_str(&client.id) {
            req.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-agent-client-id"),
                v,
            );
        }
        if let Ok(v) = axum::http::HeaderValue::from_str(&client.name) {
            req.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-agent-client-name"),
                v,
            );
        }
        if let Some(ref software_id) = client.software_id
            && let Ok(v) = axum::http::HeaderValue::from_str(software_id)
        {
            req.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-agent-software-id"),
                v,
            );
        }
        if let Some(ref software_version) = client.software_version
            && let Ok(v) = axum::http::HeaderValue::from_str(software_version)
        {
            req.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-agent-software-version"),
                v,
            );
        }
    }

    let req_method = req.method().clone();
    let req_uri = req.uri().clone();
    tracing::debug!(
        event = "oauth_auth_calling_next",
        method = %req_method,
        uri = %req_uri,
        user_id = %user_id,
        client_id = ?client_id,
        "Authentication successful, calling next handler"
    );

    let response = next.run(req).await;

    let response_status = response.status();
    if response_status.is_server_error() {
        tracing::error!(
            event = "oauth_auth_response_error",
            method = %req_method,
            uri = %req_uri,
            status = %response_status,
            user_id = %user_id,
            "Handler returned server error after OAuth auth"
        );
    } else {
        tracing::debug!(
            event = "oauth_auth_response",
            method = %req_method,
            uri = %req_uri,
            status = %response_status,
            "Request completed"
        );
    }

    response
}

/// The MCP server operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpMode {
    /// Local stdio mode — for Claude Desktop and local MCP clients.
    /// Requires `API_KEY` env var.
    Stdio,
    /// HTTP mode with static bearer token auth.
    /// Requires `API_KEY` and `AUTH_TOKEN` env vars.
    Http,
    /// Hosted HTTP mode with full OAuth 2.1 + PKCE (production).
    /// Requires `DATABASE_URL` and `PUBLIC_URL` env vars.
    Server,
}

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub passwords_master_password_file: Option<std::path::PathBuf>,
}

/// Start the MCP server in the given mode.
#[allow(clippy::result_large_err)]
pub async fn run(mode: McpMode) -> Result<()> {
    run_with_options(mode, RunOptions::default()).await
}

#[allow(clippy::result_large_err)]
pub async fn run_with_options(mode: McpMode, options: RunOptions) -> Result<()> {
    match mode {
        McpMode::Stdio => {
            let mut config = Config::from_env_for_command("start")?;
            config.passwords_master_password_file = options.passwords_master_password_file;

            // Stdio mode: log to stderr to avoid interfering with JSON-RPC on stdout
            let _guard = telemetry::init_subscriber(true);

            tracing::info!("Starting in stdio mode (local)");
            run_stdio(config).await
        }
        McpMode::Http => {
            let mut config = Config::from_env_for_command("start:http")?;
            config.passwords_master_password_file = options.passwords_master_password_file;

            // HTTP mode with simple token auth: log to stdout normally
            let _guard = telemetry::init_subscriber(false);

            tracing::info!("Starting in Streamable HTTP mode (simple auth)");
            run_http(config).await
        }
        McpMode::Server => {
            if options.passwords_master_password_file.is_some() {
                anyhow::bail!(
                    "--passwords-master-password-file is only available in local MCP modes"
                );
            }
            let config = Config::from_env_for_command("start:server")?;

            // HTTP mode with full OAuth 2.1: log to stdout normally
            let _guard = telemetry::init_subscriber(false);

            tracing::info!("Starting in Streamable HTTP mode (OAuth 2.1)");
            run_oauth(config).await
        }
    }
}

/// Entry point for the `seren-mcp` standalone binary.
///
/// Parses the mode from the first CLI argument (`start`, `start:http`, `start:server`,
/// or the legacy alias `start:oauth`) and delegates to [`run`].
pub async fn run_cli() -> Result<()> {
    let (mode, options) = parse_cli_args(std::env::args().skip(1))?;
    run_with_options(mode, options).await
}

fn parse_cli_args<I>(args: I) -> Result<(McpMode, RunOptions)>
where
    I: IntoIterator<Item = String>,
{
    let mut mode = None;
    let mut options = RunOptions::default();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "start" => set_mode(&mut mode, McpMode::Stdio)?,
            "start:http" => set_mode(&mut mode, McpMode::Http)?,
            "start:server" | "start:oauth" => set_mode(&mut mode, McpMode::Server)?,
            "--passwords-master-password-file" => {
                let path = args.next().ok_or_else(|| {
                    usage_error("--passwords-master-password-file requires a path")
                })?;
                options.passwords_master_password_file = Some(path.into());
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            cmd => return Err(usage_error(format!("Unknown MCP command or option: {cmd}"))),
        }
    }

    Ok((mode.unwrap_or(McpMode::Stdio), options))
}

fn set_mode(mode: &mut Option<McpMode>, next: McpMode) -> Result<()> {
    if mode.replace(next).is_some() {
        return Err(usage_error("pass only one MCP command"));
    }
    Ok(())
}

fn usage_error(message: impl Into<String>) -> anyhow::Error {
    print_usage();
    anyhow::anyhow!(message.into())
}

fn print_usage() {
    eprintln!("Usage: seren-mcp [start|start:http|start:server] [OPTIONS]");
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  start         Start in stdio mode (local, default)");
    eprintln!("  start:http    Start in HTTP mode with simple token auth");
    eprintln!("  start:server  Start in HTTP mode with full OAuth 2.1");
    eprintln!();
    eprintln!("Options:");
    eprintln!(
        "  --passwords-master-password-file <PATH>  Read the Seren Passwords master password from a file in local MCP modes"
    );
}

async fn run_stdio(config: Config) -> Result<()> {
    let api_key = match &config.auth {
        AuthConfig::ApiKey(key) => key.clone(),
        AuthConfig::OAuth { .. } => {
            anyhow::bail!("Stdio mode requires API_KEY environment variable");
        }
    };

    let server = SerenMcpServer::new_with_passwords_api_url_and_master_password_file(
        &api_key,
        &config.api_base_url,
        &config.passwords_api_base_url,
        config.passwords_master_password_file,
    )?;

    // Use rmcp's stdio transport
    let service = server.serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;

    Ok(())
}

async fn run_http(config: Config) -> Result<()> {
    use rmcp::transport::streamable_http_server::{
        StreamableHttpService, session::never::NeverSessionManager,
    };
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use tower_http::cors::{Any, CorsLayer};

    let api_key = match &config.auth {
        AuthConfig::ApiKey(key) => key.clone(),
        AuthConfig::OAuth { .. } => {
            anyhow::bail!("start:http mode requires API_KEY (use start:server for hosted OAuth)");
        }
    };

    let auth_token = std::env::var("AUTH_TOKEN")
        .map_err(|_| anyhow::anyhow!("AUTH_TOKEN is required for start:http"))?;

    let api_base_url = config.api_base_url.clone();
    let passwords_api_base_url = config.passwords_api_base_url.clone();
    let passwords_master_password_file = config.passwords_master_password_file.clone();
    let public_url = config.public_url.clone();
    let ct = CancellationToken::new();

    tokio::spawn({
        let ct = ct.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tracing::info!("Shutdown signal received");
                ct.cancel();
            }
        }
    });

    let session_manager = Arc::new(NeverSessionManager::default());

    // Create streamable HTTP service config
    let public_urls = public_url.iter().map(String::as_str).collect::<Vec<_>>();
    let allowed_hosts = build_mcp_allowed_hosts(&public_urls);
    tracing::info!(
        allowed_hosts = ?allowed_hosts,
        "Configured MCP streamable HTTP Host allowlist"
    );
    let http_config = streamable_http_config(allowed_hosts, ct.clone());

    // Create streamable HTTP service - it's a tower Service
    let mcp_service = StreamableHttpService::new(
        move || {
            SerenMcpServer::new_with_passwords_api_url_and_master_password_file(
                &api_key,
                &api_base_url,
                &passwords_api_base_url,
                passwords_master_password_file.clone(),
            )
            .map_err(std::io::Error::other)
        },
        session_manager,
        http_config,
    );

    // CORS configuration per MCP spec - allow browser-based clients
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::header::HeaderName::from_static("x-read-only"),
        ])
        .expose_headers([axum::http::header::CONTENT_TYPE]);

    // Keep unsupported stream methods outside the authentication boundary.
    let mcp_router = axum::Router::new()
        .route(MCP_ENDPOINT_PATH, axum::routing::any_service(mcp_service))
        .layer(axum::middleware::from_fn_with_state(
            SimpleAuthState { token: auth_token },
            require_simple_auth,
        ))
        .layer(axum::middleware::from_fn(reject_unsupported_mcp_methods));

    // Health endpoints (no auth required) for k8s probes
    let health_router = axum::Router::new()
        .route("/livez", axum::routing::get(livez))
        .route("/readyz", axum::routing::get(readyz))
        .with_state(HealthCheckState { store: None });

    // Documentation fallback - serves docs at any unmatched route
    let docs_router = axum::Router::new().fallback(docs::docs_handler);

    // Combine routers - CORS must be outermost, request ID middleware before CORS
    let app = axum::Router::new()
        .merge(health_router)
        .merge(mcp_router)
        .merge(docs_router);
    #[cfg(feature = "telemetry")]
    let app = app
        .route("/metrics", axum::routing::get(metrics::metrics_handler))
        .layer(axum::middleware::from_fn(middleware::metrics_middleware));
    let app = app
        .layer(cors)
        .layer(axum::middleware::from_fn(middleware::request_id_middleware));

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    tracing::info!("Streamable HTTP MCP server listening on {}", addr);
    tracing::info!("Health endpoints:");
    tracing::info!("  GET /livez   - liveness");
    tracing::info!("  GET /readyz  - readiness");
    tracing::info!("  POST   /mcp - send JSON-RPC messages");
    tracing::info!("  GET    /mcp - method not allowed (sessionless transport)");
    tracing::info!("Auth: set `Authorization: Bearer <AUTH_TOKEN>`");
    tracing::info!("Read-only: set `x-read-only: true` header (or `READ_ONLY=true`)");

    let server_ct = ct.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            server_ct.cancelled().await;
        })
        .await?;

    Ok(())
}

async fn run_oauth(config: Config) -> Result<()> {
    use oauth::{OAuthState, oauth_router};
    use rmcp::transport::streamable_http_server::{
        StreamableHttpService, session::never::NeverSessionManager,
    };
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use tower_http::cors::{Any, CorsLayer};

    let (database_url, client_id, server_host) = match &config.auth {
        AuthConfig::OAuth {
            database_url,
            client_id,
            public_url,
        } => (database_url.clone(), client_id.clone(), public_url.clone()),
        AuthConfig::ApiKey(_) => {
            anyhow::bail!("start:server mode requires DATABASE_URL and PUBLIC_URL");
        }
    };

    // Connect to token store. Hosted OAuth mode stores upstream OAuth tokens in Postgres, so
    // the store refuses to start without OAUTH_TOKEN_ENCRYPTION_KEYS.
    let store = TokenStore::connect(&database_url).await?;
    tracing::info!("Connected to OAuth database");

    // Run database migrations (embedded at compile time)
    tracing::info!("Running database migrations");
    sqlx::migrate!("./migrations").run(store.pool()).await?;
    tracing::info!("Database migrations completed");

    // Move stored values to the first key and clear what no key opens. Runs in the background
    // so start-up is not held; each replica may run it, and its writes never overwrite another's.
    tokio::spawn({
        let store = store.clone();
        async move {
            if let Err(e) = store
                .sweep_stored_tokens(oauth::store::STORED_TOKEN_SWEEP_CHANGE_LIMIT)
                .await
            {
                tracing::warn!(event = "stored_token_key_sweep_failed", error = %e);
            }
        }
    });

    let api_base_url = config.api_base_url.clone();
    let passwords_api_base_url = config.passwords_api_base_url.clone();
    let oauth_redirect_base_url = config.oauth_redirect_base_url.clone();
    let api_base_url_for_service = api_base_url.clone();
    let passwords_api_base_url_for_service = passwords_api_base_url.clone();

    let ct = CancellationToken::new();

    tokio::spawn({
        let ct = ct.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tracing::info!("Shutdown signal received");
                ct.cancel();
            }
        }
    });

    // Periodic cleanup of expired auth requests/tokens (defense-in-depth).
    tokio::spawn({
        let store = store.clone();
        let ct = ct.clone();
        async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    _ = interval.tick() => {
                        match store.cleanup_expired(Some(1000)).await {
                            Ok(deleted) => {
                                tracing::info!(deleted_count = deleted, "OAuth cleanup completed");
                            }
                            Err(e) => {
                                tracing::warn!("OAuth cleanup failed: {}", e);
                            }
                        }
                    }
                }
            }
        }
    });

    let session_manager = Arc::new(NeverSessionManager::default());

    // Create streamable HTTP service config
    let allowed_hosts = build_mcp_allowed_hosts(&[&server_host]);
    tracing::info!(
        allowed_hosts = ?allowed_hosts,
        "Configured MCP streamable HTTP Host allowlist"
    );
    let managed_agent_allowed_hosts = allowed_hosts.clone();
    let http_config = streamable_http_config(allowed_hosts, ct.clone());

    // Create a sessionless streamable HTTP service.
    let store_for_service = Arc::new(store.clone());
    let mcp_service = StreamableHttpService::new(
        move || {
            SerenMcpServer::new_oauth_with_store_and_passwords_api_url(
                &api_base_url_for_service,
                &passwords_api_base_url_for_service,
                Some(store_for_service.clone()),
            )
            .map_err(std::io::Error::other)
        },
        session_manager,
        http_config,
    );

    // Managed agent views share the canonical OAuth resource and sessionless transport.
    let managed_agent_server = managed_agent::ManagedAgentMcpServer::new(
        &api_base_url,
        reqwest::Client::builder()
            .user_agent(format!("{}/{}", MCP_SERVER_NAME, env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(60))
            .build()?,
    );
    let managed_agent_server = managed_agent_server.with_visits_token(config.visits_token.clone());
    let managed_agent_service = StreamableHttpService::new(
        move || Ok(managed_agent_server.clone()),
        Arc::new(NeverSessionManager::default()),
        streamable_http_config(managed_agent_allowed_hosts, ct.clone()),
    );

    // CORS configuration per MCP spec
    // WWW-Authenticate and the reauth headers are exposed so browser-based MCP
    // clients can read the OAuth discovery challenge and the upstream-reauth
    // signal emitted by the auth middleware.
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::header::HeaderName::from_static("x-read-only"),
        ])
        .expose_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::header::HeaderName::from_static(REAUTH_REQUIRED_HEADER),
            axum::http::header::HeaderName::from_static(REAUTH_REASON_HEADER),
        ]);

    // Create MCP JWT signer for issuing and validating MCP access tokens
    // MCP tokens are signed with HS256 using a symmetric secret key
    let jwt_secrets = match std::env::var("JWT_SECRETS") {
        Ok(v) => v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>(),
        Err(_) => vec![std::env::var("JWT_SECRET").map_err(|_| {
            anyhow::anyhow!("JWT_SECRET or JWT_SECRETS is required for start:server mode")
        })?],
    };

    if jwt_secrets.is_empty() {
        anyhow::bail!("JWT_SECRETS is set but empty");
    }
    if jwt_secrets.iter().any(|s| s.len() < 32) {
        anyhow::bail!("All JWT secrets must be at least 32 bytes for security");
    }

    let jwt_secret_refs = jwt_secrets.iter().map(|s| s.as_bytes()).collect::<Vec<_>>();
    let jwt_signer = Arc::new(if let [secret] = jwt_secret_refs.as_slice() {
        oauth::McpJwtSigner::new(secret, &server_host)?
    } else {
        oauth::McpJwtSigner::new_with_secrets(&jwt_secret_refs, &server_host)?
    });
    tracing::info!(
        issuer = %jwt_signer.issuer(),
        audience = %jwt_signer.audience(),
        num_validation_secrets = jwt_secrets.len(),
        "MCP JWT signer initialized"
    );

    // OAuth state for routes
    // OAuth token-hash lookup cache (short TTL) to survive transient token-store failures.
    // `/revoke` shares it so a revoked session stops working on this pod at once.
    let oauth_token_cache: OAuthTokenCache = Arc::new(Mutex::new(LruCache::new(
        NonZeroUsize::new(OAUTH_TOKEN_CACHE_SIZE).expect("OAUTH_TOKEN_CACHE_SIZE must be > 0"),
    )));
    let oauth_state = Arc::new(OAuthState {
        store: store.clone(),
        http: {
            let upstream_timeout_secs = std::env::var("UPSTREAM_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(15);
            let upstream_connect_timeout_secs = std::env::var("UPSTREAM_CONNECT_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5);

            reqwest::Client::builder()
                .user_agent(format!("{}/{}", MCP_SERVER_NAME, env!("CARGO_PKG_VERSION")))
                .timeout(std::time::Duration::from_secs(upstream_timeout_secs))
                .connect_timeout(std::time::Duration::from_secs(
                    upstream_connect_timeout_secs,
                ))
                .build()?
        },
        server_host: server_host.clone(),
        upstream_client_id: client_id,
        upstream_api_base_url: api_base_url,
        upstream_oauth_redirect_base_url: oauth_redirect_base_url,
        circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
        jwt_signer,
        oauth_token_cache: oauth_token_cache.clone(),
    });

    // Clone store for health check before moving it
    let health_store = Arc::new(store.clone());

    // MCP endpoint with OAuth token validation
    // API key validation cache (5-minute TTL to reduce backend calls)
    let api_key_cache = Arc::new(Mutex::new(LruCache::new(
        NonZeroUsize::new(API_KEY_CACHE_SIZE).expect("API_KEY_CACHE_SIZE must be > 0"),
    )));
    let oauth_auth_state = OAuthAuthState {
        store,
        api_key_cache,
        oauth_token_cache,
        token_store_circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
        oauth_state: oauth_state.clone(),
    };

    // Keep unsupported MCP methods outside the authentication boundary.
    let mcp_router = axum::Router::new()
        .route(MCP_ENDPOINT_PATH, axum::routing::any_service(mcp_service))
        .route(
            "/employees/{page_slug}",
            axum::routing::any_service(managed_agent_service),
        )
        .route(
            "/passwords/hosted-agent/{identity_id}",
            axum::routing::delete(delete_hosted_passwords_agent),
        )
        .with_state(oauth_auth_state.clone())
        .layer(axum::middleware::from_fn_with_state(
            oauth_auth_state,
            require_oauth_auth,
        ))
        .layer(axum::middleware::from_fn(reject_unsupported_mcp_methods));

    // Health endpoints (no auth required) for k8s probes
    let health_router = axum::Router::new()
        .route("/livez", axum::routing::get(livez))
        .route("/readyz", axum::routing::get(readyz))
        .with_state(HealthCheckState {
            store: Some(health_store),
        });

    // Documentation fallback - serves docs at any unmatched route
    let docs_router = axum::Router::new().fallback(docs::docs_handler);

    // Combine OAuth routes, health, MCP endpoint, and docs fallback
    // CORS must be outermost, request ID middleware before CORS
    let app = axum::Router::new()
        .merge(health_router)
        .merge(oauth_router(oauth_state))
        .merge(mcp_router)
        .merge(docs_router);
    #[cfg(feature = "telemetry")]
    let app = app
        .route("/metrics", axum::routing::get(metrics::metrics_handler))
        .layer(axum::middleware::from_fn(middleware::metrics_middleware));
    let app = app
        .layer(cors)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(middleware::request_id_middleware));

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    tracing::info!("OAuth MCP server listening on {}", addr);
    tracing::info!("OAuth endpoints:");
    tracing::info!("  GET  /.well-known/oauth-protected-resource - Resource metadata (RFC 9728)");
    tracing::info!("  GET  /.well-known/oauth-authorization-server - Server metadata (RFC 8414)");
    tracing::info!("  POST /register - Dynamic client registration");
    tracing::info!("  GET  /authorize - Authorization endpoint");
    tracing::info!("  POST /token - Token endpoint");
    tracing::info!("Health endpoints:");
    tracing::info!("  GET  /livez   - liveness");
    tracing::info!("  GET  /readyz  - readiness");
    tracing::info!("MCP endpoint:");
    tracing::info!("  POST   /mcp - send JSON-RPC messages");
    tracing::info!("  GET    /mcp - method not allowed (sessionless transport)");
    tracing::info!("Server host: {}", server_host);

    let server_ct = ct.clone();
    // Use into_make_service_with_connect_info to provide SocketAddr to rate limiter.
    // SmartIpKeyExtractor falls back to ConnectInfo when proxy headers aren't present.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        server_ct.cancelled().await;
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::Request;
    use rmcp::ServerHandler;
    use rmcp::model::{ServerCapabilities, ServerConfig};
    use rmcp::transport::streamable_http_server::{
        StreamableHttpService, session::never::NeverSessionManager,
    };
    use tower::ServiceExt;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Clone)]
    struct TransportTestServer;

    impl ServerHandler for TransportTestServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }
    }

    fn sessionless_test_service() -> StreamableHttpService<TransportTestServer, NeverSessionManager>
    {
        StreamableHttpService::new(
            || Ok(TransportTestServer),
            Arc::new(NeverSessionManager::default()),
            streamable_http_config(
                vec!["localhost".to_string()],
                tokio_util::sync::CancellationToken::new(),
            ),
        )
    }

    /// Start a loopback server and count standalone `GET` requests.
    async fn spawn_transport_server(
        sessionless: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let get_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let allowed_hosts = vec!["127.0.0.1".to_string(), authority.clone()];
        let ct = tokio_util::sync::CancellationToken::new();

        let route = if sessionless {
            axum::routing::any_service(StreamableHttpService::new(
                || Ok(TransportTestServer),
                Arc::new(NeverSessionManager::default()),
                streamable_http_config(allowed_hosts, ct),
            ))
        } else {
            let mut config = streamable_http_config(allowed_hosts, ct);
            config.legacy_session_mode = true;
            config.sse_retry = Some(std::time::Duration::from_millis(50));
            axum::routing::any_service(StreamableHttpService::new(
                || Ok(TransportTestServer),
                Arc::new(LocalSessionManager::default()),
                config,
            ))
        };

        let counter = get_requests.clone();
        let app = axum::Router::new()
            .route(MCP_ENDPOINT_PATH, route)
            .layer(axum::middleware::from_fn(reject_unsupported_mcp_methods))
            .layer(axum::middleware::from_fn(
                move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                    let counter = counter.clone();
                    async move {
                        if req.method() == axum::http::Method::GET {
                            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        next.run(req).await
                    }
                },
            ));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (authority, get_requests)
    }

    async fn connect_legacy_client(
        authority: &str,
    ) -> rmcp::service::RunningService<rmcp::RoleClient, rmcp::model::InitializeRequestParams> {
        use rmcp::ServiceExt;
        use rmcp::model::{ClientCapabilities, ClientConfig, Implementation, ProtocolVersion};
        use rmcp::transport::StreamableHttpClientTransport;

        let transport = StreamableHttpClientTransport::from_uri(format!("http://{authority}/mcp"));
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("legacy-reconnect-test-client", "1.0.0"),
        )
        .with_protocol_version(ProtocolVersion::V_2025_11_25)
        .serve(transport)
        .await
        .expect("legacy client must complete initialization")
    }

    #[tokio::test]
    async fn legacy_sessions_are_what_make_a_client_open_a_standalone_stream() {
        let (authority, get_requests) = spawn_transport_server(false).await;
        let client = connect_legacy_client(&authority).await;

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            get_requests.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "session-mode server must open a standalone GET stream",
        );

        client.cancel().await.expect("clean shutdown");
    }

    /// Verify sessionless initialization does not start a standalone stream.
    #[tokio::test]
    async fn a_legacy_client_never_opens_a_standalone_stream() {
        use rmcp::model::ProtocolVersion;

        let (authority, get_requests) = spawn_transport_server(true).await;
        let client = connect_legacy_client(&authority).await;

        assert_eq!(
            client.peer_info().map(|info| info.protocol_version.clone()),
            Some(ProtocolVersion::V_2025_11_25),
            "the server must still negotiate the legacy protocol version",
        );
        // Request-scoped operations must remain usable after initialization.
        client
            .list_tools(Default::default())
            .await
            .expect("tools/list must work without a session");

        // Allow any asynchronously spawned stream request to start.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(
            get_requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "sessionless client opened an unsupported standalone GET stream",
        );

        client.cancel().await.expect("clean shutdown");
    }

    /// Build the production middleware order with rejecting test authentication.
    fn guarded_router_with_rejecting_auth() -> axum::Router {
        async fn always_unauthorized(
            _req: axum::http::Request<axum::body::Body>,
            _next: axum::middleware::Next,
        ) -> axum::response::Response {
            axum::response::Response::builder()
                .status(axum::http::StatusCode::UNAUTHORIZED)
                .body(axum::body::Body::empty())
                .unwrap()
        }

        axum::Router::new()
            .route(
                MCP_ENDPOINT_PATH,
                axum::routing::any(|| async { "transport reached" }),
            )
            .route(
                "/employees/{page_slug}",
                axum::routing::any(|| async { "employee transport reached" }),
            )
            .route(
                "/passwords/hosted-agent/{identity_id}",
                axum::routing::delete(|| async { "passwords reached" }),
            )
            .layer(axum::middleware::from_fn(always_unauthorized))
            .layer(axum::middleware::from_fn(reject_unsupported_mcp_methods))
    }

    async fn guarded_status(method: axum::http::Method, uri: &str) -> axum::http::Response<Body> {
        guarded_router_with_rejecting_auth()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn stream_methods_are_rejected_before_authentication_runs() {
        for method in [axum::http::Method::GET, axum::http::Method::DELETE] {
            let response = guarded_status(method.clone(), "http://localhost/mcp").await;
            assert_eq!(
                response.status(),
                axum::http::StatusCode::METHOD_NOT_ALLOWED,
                "{method} /mcp must not reach the auth layer",
            );
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::ALLOW)
                    .and_then(|value| value.to_str().ok()),
                Some("POST"),
            );
        }
    }

    async fn guarded_request_with_accept(
        method: &str,
        path: &str,
        accepts: &[&str],
    ) -> axum::http::Response<Body> {
        let mut request = Request::builder().method(method).uri(path);
        for accept in accepts {
            request = request.header(axum::http::header::ACCEPT, *accept);
        }
        guarded_router_with_rejecting_auth()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn browser_requests_redirect_before_authentication_runs() {
        for (method, path, accepts, location) in [
            (
                "GET",
                "/employees/roxy-barlow",
                vec!["text/html,application/xhtml+xml,*/*;q=0.8"],
                "https://serendb.com/roxy-barlow#mcp",
            ),
            (
                "GET",
                "/employees/roxy-barlow",
                vec!["*/*"],
                "https://serendb.com/roxy-barlow#mcp",
            ),
            (
                "HEAD",
                "/employees/roxy-barlow",
                vec!["text/html"],
                "https://serendb.com/roxy-barlow#mcp",
            ),
            (
                "GET",
                "/employees/unknown-employee_123?source=share",
                vec!["Text/HTML; charset=utf-8"],
                "https://serendb.com/unknown-employee_123#mcp",
            ),
            ("GET", "/mcp", vec!["text/html"], "/"),
            ("HEAD", "/mcp", vec!["*/*"], "/"),
            ("GET", "/mcp", vec!["application/json", "text/html"], "/"),
        ] {
            let response = guarded_request_with_accept(method, path, &accepts).await;
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SEE_OTHER,
                "{method} {path} {accepts:?}"
            );
            assert_eq!(response.headers()[axum::http::header::LOCATION], location);
            assert_eq!(response.headers()[axum::http::header::VARY], "Accept");
            assert!(
                axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn browser_redirect_preserves_mcp_method_rejections() {
        for path in ["/employees/roxy-barlow", "/mcp"] {
            for (method, accepts) in [
                ("GET", vec!["text/event-stream"]),
                ("GET", vec!["text/html, text/event-stream"]),
                ("GET", vec!["*/*", "Text/Event-Stream; charset=utf-8"]),
                ("GET", vec![]),
                ("GET", vec!["application/json"]),
                ("GET", vec!["text/html-extra"]),
                ("DELETE", vec!["text/html"]),
                ("DELETE", vec!["text/event-stream"]),
                ("DELETE", vec![]),
            ] {
                let response = guarded_request_with_accept(method, path, &accepts).await;
                assert_eq!(
                    response.status(),
                    axum::http::StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {path} {accepts:?}"
                );
                assert_eq!(response.headers()[axum::http::header::ALLOW], "POST");
                assert!(
                    response
                        .headers()
                        .get(axum::http::header::LOCATION)
                        .is_none()
                );
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap()
                        .as_ref(),
                    b"Method Not Allowed"
                );
            }
        }
    }

    #[tokio::test]
    async fn browser_redirect_preserves_authentication_for_other_requests() {
        for (method, path, accepts) in [
            ("GET", "/employees/", vec!["text/html"]),
            ("GET", "/employees/Bad%20Slug", vec!["text/html"]),
            ("HEAD", "/employees/Bad%20Slug", vec!["*/*"]),
            ("GET", "/livez", vec!["text/html"]),
            ("POST", "/employees/roxy-barlow", vec!["text/html"]),
            ("POST", "/mcp", vec!["text/html"]),
            ("HEAD", "/employees/roxy-barlow", vec![]),
            (
                "HEAD",
                "/employees/roxy-barlow",
                vec!["text/html, text/event-stream"],
            ),
            ("HEAD", "/mcp", vec!["text/event-stream"]),
        ] {
            let response = guarded_request_with_accept(method, path, &accepts).await;
            assert_eq!(
                response.status(),
                axum::http::StatusCode::UNAUTHORIZED,
                "{method} {path} {accepts:?}"
            );
            assert!(
                response
                    .headers()
                    .get(axum::http::header::LOCATION)
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn the_guard_does_not_shadow_other_routes_or_methods() {
        // POST remains subject to authentication.
        assert_eq!(
            guarded_status(axum::http::Method::POST, "http://localhost/mcp")
                .await
                .status(),
            axum::http::StatusCode::UNAUTHORIZED,
        );
        // Non-MCP DELETE remains subject to authentication.
        assert_eq!(
            guarded_status(
                axum::http::Method::DELETE,
                "http://localhost/passwords/hosted-agent/abc",
            )
            .await
            .status(),
            axum::http::StatusCode::UNAUTHORIZED,
        );
        // Unrelated GET remains subject to authentication.
        assert_eq!(
            guarded_status(axum::http::Method::GET, "http://localhost/livez")
                .await
                .status(),
            axum::http::StatusCode::UNAUTHORIZED,
        );
    }

    /// Verify the guard preserves the RMCP transport response.
    #[tokio::test]
    async fn the_guard_matches_the_transport_rejection_byte_for_byte() {
        for method in [axum::http::Method::GET, axum::http::Method::DELETE] {
            let from_transport = sessionless_test_service()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("http://localhost/mcp")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let from_guard = guarded_status(method.clone(), "http://localhost/mcp").await;

            assert_eq!(from_transport.status(), from_guard.status(), "{method}");
            assert_eq!(
                from_transport.headers().get(axum::http::header::ALLOW),
                from_guard.headers().get(axum::http::header::ALLOW),
                "{method}",
            );

            let transport_body =
                axum::body::to_bytes(Body::new(from_transport.into_body()), 64 * 1024)
                    .await
                    .unwrap();
            let guard_body = axum::body::to_bytes(from_guard.into_body(), 64 * 1024)
                .await
                .unwrap();
            assert_eq!(transport_body, guard_body, "{method}");
        }
    }

    #[tokio::test]
    async fn sessionless_transport_rejects_standalone_get_streams() {
        let response = sessionless_test_service()
            .oneshot(
                Request::builder()
                    .method(axum::http::Method::GET)
                    .uri("http://localhost/mcp")
                    .header(axum::http::header::ACCEPT, "text/event-stream")
                    .header("mcp-session-id", "restored-session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            axum::http::StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            Some("POST")
        );
    }

    #[tokio::test]
    async fn legacy_initialize_is_served_without_creating_a_session() {
        let initialize = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {
                    "name": "legacy-test-client",
                    "version": "1.0.0"
                }
            }
        });
        let response = sessionless_test_service()
            .oneshot(
                Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("http://localhost/mcp")
                    .header(
                        axum::http::header::ACCEPT,
                        "application/json, text/event-stream",
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&initialize).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert!(response.headers().get("mcp-session-id").is_none());
        let body = axum::body::to_bytes(Body::new(response.into_body()), 64 * 1024)
            .await
            .unwrap();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("protocolVersion")
        );
    }

    #[tokio::test]
    async fn current_protocol_discovery_is_served_without_creating_a_session() {
        let discover = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "current-test-client",
                        "version": "1.0.0"
                    },
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        });
        let response = sessionless_test_service()
            .oneshot(
                Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("http://localhost/mcp")
                    .header(
                        axum::http::header::ACCEPT,
                        "application/json, text/event-stream",
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .header("mcp-protocol-version", "2026-07-28")
                    .header("mcp-method", "server/discover")
                    .body(Body::from(serde_json::to_vec(&discover).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert!(response.headers().get("mcp-session-id").is_none());
        let body = axum::body::to_bytes(Body::new(response.into_body()), 64 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("supportedVersions"));
        assert!(body.contains("2026-07-28"));
    }

    #[test]
    fn auth_me_scopes_become_managed_mutation_capabilities() {
        let api_key_id = Uuid::from_u128(20);
        let user_info: seren::DataResponseUserMeData = serde_json::from_value(serde_json::json!({
            "id": Uuid::from_u128(21),
            "email": "operator@seren.ai",
            "email_verified": true,
            "name": "Operator",
            "status": "active",
            "created_at": "2026-07-30T12:00:00Z",
            "default_organization_id": Uuid::from_u128(22),
            "api_key_id": api_key_id,
            "api_key_type": "user",
            "api_key_scopes": [
                "publisher:seren-agent",
                "managed-deployment:update"
            ]
        }))
        .expect("scoped /auth/me response");

        assert_eq!(
            SerenRequestCredential::from_user_me(&user_info),
            SerenRequestCredential::UserApiKey {
                api_key_id: Some(api_key_id),
                api_key_scopes: Some(vec![
                    "publisher:seren-agent".to_string(),
                    "managed-deployment:update".to_string(),
                ]),
            }
        );
    }

    #[test]
    fn extract_bearer_token_is_case_insensitive_and_trims() {
        let request = Request::builder()
            .uri("http://localhost/")
            .header(axum::http::header::AUTHORIZATION, "bEaReR   token123  ")
            .body(Body::empty())
            .unwrap();

        assert_eq!(extract_bearer_token(&request), Some("token123"));

        let request = Request::builder()
            .uri("http://localhost/")
            .header(axum::http::header::AUTHORIZATION, "Basic abc")
            .body(Body::empty())
            .unwrap();

        assert_eq!(extract_bearer_token(&request), None);
    }

    #[test]
    fn parse_cli_args_accepts_passwords_master_password_file() {
        let (mode, options) = parse_cli_args([
            "start".to_string(),
            "--passwords-master-password-file".to_string(),
            "/tmp/password".to_string(),
        ])
        .unwrap();

        assert_eq!(mode, McpMode::Stdio);
        assert_eq!(
            options.passwords_master_password_file,
            Some(std::path::PathBuf::from("/tmp/password"))
        );
    }

    #[test]
    fn parse_cli_args_defaults_to_start_with_passwords_file() {
        let (mode, options) = parse_cli_args([
            "--passwords-master-password-file".to_string(),
            "/tmp/password".to_string(),
        ])
        .unwrap();

        assert_eq!(mode, McpMode::Stdio);
        assert_eq!(
            options.passwords_master_password_file,
            Some(std::path::PathBuf::from("/tmp/password"))
        );
    }

    #[tokio::test]
    async fn require_simple_auth_enforces_bearer_token() {
        let app = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                SimpleAuthState {
                    token: "secret".to_string(),
                },
                require_simple_auth,
            ));

        // Missing auth => 401
        let response = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);

        // Wrong token => 401
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(axum::http::header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);

        // Correct token (case-insensitive scheme) => 200
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(axum::http::header::AUTHORIZATION, "bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn validate_api_key_retries_transient_auth_backend_failure() {
        let upstream = MockServer::start().await;
        let api_key = "seren_test_key";

        Mock::given(method("GET"))
            .and(path("/auth/me"))
            .and(header("authorization", format!("Bearer {api_key}")))
            .respond_with(ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "error": "temporarily unavailable"
            })))
            .with_priority(1)
            .up_to_n_times(1)
            .mount(&upstream)
            .await;

        let user_id = Uuid::new_v4();
        let organization_id = Uuid::new_v4();
        Mock::given(method("GET"))
            .and(path("/auth/me"))
            .and(header("authorization", format!("Bearer {api_key}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": user_id,
                    "email": "user@example.com",
                    "email_verified": true,
                    "name": "Test User",
                    "status": "active",
                    "created_at": "2026-01-01T00:00:00Z",
                    "default_organization_id": organization_id
                }
            })))
            .with_priority(2)
            .mount(&upstream)
            .await;

        let user = validate_api_key_uncached_with_retry(
            &upstream.uri(),
            api_key,
            &oauth::circuit_breaker::create_oauth_circuit_breaker(),
        )
        .await
        .expect("transient validation failure should be retried");

        assert_eq!(user.id, user_id);
    }

    #[test]
    fn is_seren_api_key_detects_prefix() {
        // Valid Seren API keys (start with "seren_")
        assert!(is_seren_api_key("seren_aK4iP9zB1234567890"));
        assert!(is_seren_api_key("seren_"));
        assert!(is_seren_api_key("seren_abc"));

        // Not Seren API keys
        assert!(!is_seren_api_key("sk-1234567890abcdef"));
        assert!(!is_seren_api_key("simple-api-key"));
        assert!(!is_seren_api_key("1234567890"));
        assert!(!is_seren_api_key(""));

        // JWTs are not API keys
        assert!(!is_seren_api_key(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ));

        // Case sensitive - must be lowercase
        assert!(!is_seren_api_key("SEREN_abc"));
        assert!(!is_seren_api_key("Seren_abc"));
    }

    #[test]
    fn build_www_authenticate_includes_error_and_resource_metadata() {
        let header = OAuthAuthState::build_www_authenticate(
            "invalid_token",
            "Bad \"token\"\ntry again",
            "https://mcp.serendb.com/",
        );

        assert!(header.starts_with("Bearer "));
        assert!(header.contains(&format!(r#"realm="{}""#, MCP_AUTH_REALM)));
        assert!(header.contains(
            r#"resource_metadata="https://mcp.serendb.com/.well-known/oauth-protected-resource""#
        ));
        assert!(header.contains(r#"error="invalid_token""#));
        assert!(header.contains(r#"error_description="Bad \"token\" try again""#));
    }

    #[tokio::test]
    async fn upstream_reauth_required_response_is_machine_readable() {
        let response = OAuthAuthState::upstream_reauth_required_response_for_server(
            "Upstream authorization expired (re-authentication required)",
            REAUTH_REASON_AUTHORIZATION_EXPIRED,
            "https://mcp.serendb.com/",
        );

        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let headers = response.headers();
        assert_eq!(
            headers
                .get(axum::http::HeaderName::from_static(REAUTH_REQUIRED_HEADER))
                .and_then(|value| value.to_str().ok()),
            Some("true")
        );
        assert_eq!(
            headers
                .get(axum::http::HeaderName::from_static(REAUTH_REASON_HEADER))
                .and_then(|value| value.to_str().ok()),
            Some(REAUTH_REASON_AUTHORIZATION_EXPIRED)
        );
        assert!(
            headers
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains(
                    r#"resource_metadata="https://mcp.serendb.com/.well-known/oauth-protected-resource""#
                ))
        );

        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "invalid_token");
        assert_eq!(body["reauth_required"], true);
        assert_eq!(body["reauth_reason"], REAUTH_REASON_AUTHORIZATION_EXPIRED);
    }

    #[test]
    fn build_mcp_allowed_hosts_includes_public_and_local_hosts() {
        let hosts = build_mcp_allowed_hosts(&[
            "https://mcp.serendb.com/mcp",
            "https://staging-mcp.serendb.com:8443/mcp",
            "not a url",
        ]);

        assert!(hosts.contains(&"localhost".to_string()));
        assert!(hosts.contains(&"127.0.0.1".to_string()));
        assert!(hosts.contains(&"::1".to_string()));
        assert!(hosts.contains(&"mcp.serendb.com".to_string()));
        assert!(hosts.contains(&"staging-mcp.serendb.com:8443".to_string()));
        assert!(hosts.contains(&"staging-mcp.serendb.com".to_string()));
    }

    #[test]
    fn parse_cli_args_parses_server_mode_with_file() {
        // Parsing is permissive; run_with_options enforces the hosted rejection.
        let (mode, options) = parse_cli_args([
            "start:server".to_string(),
            "--passwords-master-password-file".to_string(),
            "/tmp/password".to_string(),
        ])
        .unwrap();

        assert_eq!(mode, McpMode::Server);
        assert_eq!(
            options.passwords_master_password_file,
            Some(std::path::PathBuf::from("/tmp/password"))
        );
    }

    #[test]
    fn parse_cli_args_requires_file_value() {
        let err = parse_cli_args([
            "start".to_string(),
            "--passwords-master-password-file".to_string(),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("requires a path"));
    }

    #[test]
    fn parse_cli_args_rejects_two_modes() {
        let err = parse_cli_args(["start".to_string(), "start:http".to_string()]).unwrap_err();
        assert!(err.to_string().contains("only one MCP command"));
    }

    #[tokio::test]
    async fn run_with_options_rejects_master_password_file_in_server_mode() {
        let options = RunOptions {
            passwords_master_password_file: Some(std::path::PathBuf::from("/tmp/password")),
        };

        let err = run_with_options(McpMode::Server, options)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("only available in local MCP modes")
        );
    }

    // ------------------------------------------------------------------------
    // OAuth token-store cache, expiry, timeout and retry behavior.
    // ------------------------------------------------------------------------

    /// A live session record keyed, like production records, by the SHA-256 hash of `label`.
    fn make_refresh_token(label: &str) -> oauth::store::RefreshToken {
        oauth::store::RefreshToken {
            token_hash: TokenStore::hash_refresh_token(label),
            client_id: "client-1".to_string(),
            user_id: Uuid::new_v4(),
            scope: "api".to_string(),
            expires_at: None,
            created_at: jiff::Timestamp::now(),
            upstream_access_token: "upstream-access".to_string(),
            upstream_refresh_token: Some("upstream-refresh".to_string()),
            upstream_expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        }
    }

    fn empty_oauth_token_cache() -> OAuthTokenCache {
        Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(OAUTH_TOKEN_CACHE_SIZE).unwrap(),
        )))
    }

    /// A bearer validated within the cache TTL still authenticates when the underlying store
    /// lookup then returns an error (parity with the API-key cache surviving an upstream blip).
    #[tokio::test]
    async fn oauth_bearer_cached_within_ttl_survives_store_error() {
        let cache = empty_oauth_token_cache();
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let refresh_token = make_refresh_token("abc");
        let token_hash = refresh_token.token_hash.as_str();

        // First lookup succeeds and populates the cache.
        let ok = lookup_refresh_token_by_hash_cached(&cache, &breaker, token_hash, || {
            let refresh_token = refresh_token.clone();
            async move { Ok(Some(refresh_token)) }
        })
        .await
        .expect("first lookup should succeed");
        assert_eq!(ok.token_hash, token_hash);

        // The store now fails, but the live cache entry still authenticates the bearer.
        let cached = lookup_refresh_token_by_hash_cached(&cache, &breaker, token_hash, || async {
            Err::<Option<oauth::store::RefreshToken>, _>(crate::error::McpError::Database(
                sqlx::Error::PoolTimedOut,
            ))
        })
        .await
        .expect("cache hit within TTL must authenticate despite the store error");
        assert_eq!(cached.token_hash, token_hash);
    }

    /// An immediate transient failure gets one delayed retry and a temporary-unavailability response.
    #[tokio::test(start_paused = true)]
    async fn store_failure_is_bounded_and_maps_to_retry_after_503() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();

        let started = tokio::time::Instant::now();
        let err = lookup_refresh_token_with_retry(&breaker, || async {
            Err::<Option<oauth::store::RefreshToken>, _>(crate::error::McpError::Database(
                sqlx::Error::PoolTimedOut,
            ))
        })
        .await
        .expect_err("a store failure must surface as an error");
        assert_eq!(err, OAuthTokenLookupError::Upstream);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(100)
                && elapsed < std::time::Duration::from_millis(110),
            "one 100 ms retry delay, got {elapsed:?}"
        );

        let response = token_lookup_unavailable_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], "5");
        assert!(
            !response
                .headers()
                .contains_key(axum::http::header::WWW_AUTHENTICATE)
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "server_error");
        assert_eq!(body["error_description"], "Token lookup failed");
    }

    /// A genuinely invalid/unknown bearer surfaces as `NotFound` (caller returns 401 invalid_token)
    /// and is never written to the resilience cache.
    #[tokio::test]
    async fn invalid_bearer_returns_not_found_and_is_not_cached() {
        let cache = empty_oauth_token_cache();
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let token_hash = TokenStore::hash_refresh_token("unknown");

        let err = lookup_refresh_token_by_hash_cached(&cache, &breaker, &token_hash, || async {
            Ok::<Option<oauth::store::RefreshToken>, crate::error::McpError>(None)
        })
        .await
        .expect_err("an unknown bearer must not authenticate");
        assert_eq!(err, OAuthTokenLookupError::NotFound);

        let mut guard = cache.lock().await;
        assert!(
            guard.get(&token_hash).is_none(),
            "an invalid/unknown bearer must never populate the resilience cache"
        );
    }

    /// An unupgraded legacy record keyed by its plaintext refresh token is never cached.
    #[tokio::test]
    async fn oauth_token_cache_only_retains_hashed_keys() {
        let cache = empty_oauth_token_cache();
        let mut token = make_refresh_token("legacy");
        token.token_hash = "legacy-plaintext-refresh-token".to_string();
        cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
        assert!(cache.lock().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn oauth_token_cache_expires_at_session_deadline_or_short_ttl() {
        for lifetime in [None, Some(jiff::SignedDuration::from_secs(5))] {
            let cache = empty_oauth_token_cache();
            let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
            let mut token = make_refresh_token("expiry-hash");
            token.expires_at = lifetime.map(|duration| jiff::Timestamp::now() + duration);
            cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
            let elapsed = if lifetime.is_some() { 6 } else { 61 };
            tokio::time::advance(std::time::Duration::from_secs(elapsed)).await;
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let result =
                lookup_refresh_token_by_hash_cached(&cache, &breaker, &token.token_hash, || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async { Ok(None) }
                })
                .await;
            assert_eq!(result.unwrap_err(), OAuthTokenLookupError::NotFound);
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(cache.lock().await.is_empty());
        }
    }

    #[tokio::test]
    async fn oauth_token_cache_never_accepts_an_expired_session() {
        let cache = empty_oauth_token_cache();
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let mut token = make_refresh_token("expired-hash");
        token.expires_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1));
        cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
        assert!(cache.lock().await.is_empty());
        // Even a cache entry with an unexpired timer cannot extend the session's absolute expiry.
        cache.lock().await.put(
            token.token_hash.clone(),
            CachedRefreshTokenLookup {
                refresh_token: token.clone(),
                expires_at: tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            },
        );
        let result =
            lookup_refresh_token_by_hash_cached(&cache, &breaker, &token.token_hash, || {
                let token = token.clone();
                async move { Ok(Some(token)) }
            })
            .await;
        assert_eq!(result.unwrap_err(), OAuthTokenLookupError::NotFound);
        assert!(cache.lock().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn oauth_store_timeout_retries_once_with_a_bounded_lookup_budget() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        let error = lookup_refresh_token_with_retry(&breaker, || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending::<crate::error::Result<Option<oauth::store::RefreshToken>>>()
        })
        .await
        .unwrap_err();
        assert_eq!(error, OAuthTokenLookupError::Upstream);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(4100)
                && elapsed < std::time::Duration::from_millis(4110),
            "two 2 s attempts and one 100 ms delay, got {elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn oauth_store_transient_error_recovers_on_one_retry() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let token = make_refresh_token("recovered-hash");
        let result = lookup_refresh_token_with_retry(&breaker, || {
            let attempt = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let token = token.clone();
            async move {
                if attempt == 0 {
                    Err(crate::error::McpError::Database(sqlx::Error::PoolTimedOut))
                } else {
                    Ok(Some(token))
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(result.token_hash, token.token_hash);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(breaker.is_call_permitted());
    }

    #[tokio::test]
    async fn oauth_store_permanent_error_is_not_retried() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let error = lookup_refresh_token_with_retry(&breaker, || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {
                Err(crate::error::McpError::Config(
                    "invalid encrypted token record".into(),
                ))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(error, OAuthTokenLookupError::Upstream);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A database error carrying only an SQLSTATE, as returned by the server.
    #[derive(Debug)]
    struct SqlStateError(&'static str);

    impl std::fmt::Display for SqlStateError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "database error {}", self.0)
        }
    }

    impl std::error::Error for SqlStateError {}

    impl sqlx::error::DatabaseError for SqlStateError {
        fn message(&self) -> &str {
            "database error"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    #[tokio::test(start_paused = true)]
    async fn oauth_store_retries_only_transient_sqlstates() {
        for (code, expected_calls) in [
            ("08006", 2),
            ("40001", 2),
            ("40P01", 2),
            ("53300", 2),
            ("57P01", 2),
            ("42501", 1),
            ("42P01", 1),
            ("23505", 1),
        ] {
            let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let error = lookup_refresh_token_with_retry(&breaker, || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    Err(crate::error::McpError::Database(sqlx::Error::from(
                        SqlStateError(code),
                    )))
                }
            })
            .await
            .unwrap_err();
            assert_eq!(error, OAuthTokenLookupError::Upstream, "SQLSTATE {code}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                expected_calls,
                "SQLSTATE {code}"
            );
        }
    }

    /// Only exhausted availability failures count toward the store breaker: permanent faults in
    /// one record do not open it, and any answer from the store resets the consecutive count.
    #[tokio::test(start_paused = true)]
    async fn oauth_store_breaker_counts_only_availability_failures() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let permanent = || async {
            Err::<Option<oauth::store::RefreshToken>, _>(crate::error::McpError::Config(
                "undecryptable token record".into(),
            ))
        };
        let transient = || async {
            Err::<Option<oauth::store::RefreshToken>, _>(crate::error::McpError::Database(
                sqlx::Error::PoolTimedOut,
            ))
        };

        for _ in 0..10 {
            let error = lookup_refresh_token_with_retry(&breaker, permanent)
                .await
                .unwrap_err();
            assert_eq!(error, OAuthTokenLookupError::Upstream);
        }
        assert!(breaker.is_call_permitted());

        for _ in 0..4 {
            let _ = lookup_refresh_token_with_retry(&breaker, transient).await;
        }
        let error = lookup_refresh_token_with_retry(&breaker, || async { Ok(None) })
            .await
            .unwrap_err();
        assert_eq!(error, OAuthTokenLookupError::NotFound);
        for _ in 0..4 {
            let _ = lookup_refresh_token_with_retry(&breaker, transient).await;
        }
        assert!(breaker.is_call_permitted());

        let _ = lookup_refresh_token_with_retry(&breaker, transient).await;
        assert!(!breaker.is_call_permitted());
    }

    #[tokio::test]
    async fn oauth_unknown_sessions_do_not_open_the_store_breaker() {
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..6 {
            let error = lookup_refresh_token_with_retry(&breaker, || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(None) }
            })
            .await
            .unwrap_err();
            assert_eq!(error, OAuthTokenLookupError::NotFound);
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 6);
        assert!(breaker.is_call_permitted());
    }

    #[tokio::test]
    async fn oauth_fresh_cache_survives_an_open_store_breaker() {
        let cache = empty_oauth_token_cache();
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let token = make_refresh_token("cached-during-open-breaker");
        cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
        for _ in 0..5 {
            breaker.record_failure();
        }
        assert!(!breaker.is_call_permitted());
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result =
            lookup_refresh_token_by_hash_cached(&cache, &breaker, &token.token_hash, || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(None) }
            })
            .await
            .unwrap();
        assert_eq!(result.token_hash, token.token_hash);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let error = lookup_refresh_token_with_retry(&breaker, || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(None) }
        })
        .await
        .unwrap_err();
        assert_eq!(error, OAuthTokenLookupError::Upstream);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn oauth_cache_replaces_old_upstream_credentials_after_refresh() {
        let cache = empty_oauth_token_cache();
        let breaker = oauth::circuit_breaker::create_oauth_circuit_breaker();
        let mut token = make_refresh_token("refreshed-hash");
        cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
        token.upstream_access_token = "new-upstream-access".into();
        token.upstream_refresh_token = Some("new-upstream-refresh".into());
        cache_refresh_token_lookup(&cache, &token.token_hash, &token).await;
        let cached =
            lookup_refresh_token_by_hash_cached(&cache, &breaker, &token.token_hash, || async {
                Ok(None)
            })
            .await
            .unwrap();
        assert_eq!(cached.upstream_access_token, token.upstream_access_token);
        assert_eq!(cached.upstream_refresh_token, token.upstream_refresh_token);
    }

    /// OAuth middleware state whose token store refuses every connection.
    fn unreachable_store_oauth_auth_state() -> OAuthAuthState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgresql://postgres@127.0.0.1:1/unreachable")
            .expect("lazy pool");
        let store = TokenStore::new(pool, oauth::store::test_token_cipher());
        let oauth_token_cache = empty_oauth_token_cache();
        let oauth_state = Arc::new(OAuthState {
            store: store.clone(),
            http: reqwest::Client::new(),
            server_host: "http://mcp.test".to_string(),
            upstream_client_id: "upstream-client-id".to_string(),
            upstream_api_base_url: "http://127.0.0.1:1".to_string(),
            upstream_oauth_redirect_base_url: "http://127.0.0.1:1".to_string(),
            circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
            jwt_signer: Arc::new(
                oauth::McpJwtSigner::new(b"test-secret-key-at-least-32-bytes!!", "http://mcp.test")
                    .unwrap(),
            ),
            oauth_token_cache: oauth_token_cache.clone(),
        });
        OAuthAuthState {
            store,
            api_key_cache: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(API_KEY_CACHE_SIZE).unwrap(),
            ))),
            oauth_token_cache,
            token_store_circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
            oauth_state,
        }
    }

    /// Through the real middleware, a cached session keeps authenticating while the store is
    /// unreachable, and uncached `rth` and legacy user/client lookups return a retryable 503.
    #[tokio::test]
    async fn oauth_middleware_serves_cached_sessions_and_reports_store_outage() {
        let state = unreachable_store_oauth_auth_state();
        let user_id = Uuid::new_v4();
        let mut cached = make_refresh_token("cached-session");
        cached.user_id = user_id;
        cache_refresh_token_lookup(&state.oauth_token_cache, &cached.token_hash, &cached).await;

        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::get(|request: Request<Body>| async move {
                    request
                        .headers()
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string()
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_oauth_auth,
            ));
        let request_with_rth = |rth: Option<&str>| {
            let (jwt, _) = state
                .oauth_state
                .jwt_signer
                .sign_access_token(user_id, "client-1", "api", None, None, rth)
                .unwrap();
            Request::get("/")
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap()
        };

        let response = app
            .clone()
            .oneshot(request_with_rth(Some(cached.token_hash.as_str())))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Bearer upstream-access");

        let uncached = TokenStore::hash_refresh_token("uncached-session");
        for request in [
            request_with_rth(Some(uncached.as_str())),
            request_with_rth(None),
        ] {
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], "5");
            assert!(
                !response
                    .headers()
                    .contains_key(axum::http::header::WWW_AUTHENTICATE)
            );
        }
    }

    /// `/revoke` with an MCP access token deletes that token's session, so the real request check
    /// refuses it, while the user's other sessions, other clients' tokens and invalid tokens are
    /// left alone.
    #[tokio::test]
    async fn revoking_an_access_token_signs_its_session_out() {
        if !oauth::store::integration_tests_enabled() {
            eprintln!(
                "skipping oauth integration test; set SEREN_MCP_INTEGRATION_TESTS=1 to enable"
            );
            return;
        }
        let (_container, store) = oauth::store::test_token_store().await;
        for client_id in ["client-1", "client-2", "client-3"] {
            sqlx::query(
                "INSERT INTO mcp_oauth.clients (id, name, redirect_uris, grants, scopes)
                VALUES ($1, $1, ARRAY['http://localhost/callback'],
                    ARRAY['authorization_code'], ARRAY['api'])",
            )
            .bind(client_id)
            .execute(store.pool())
            .await
            .unwrap();
        }
        let user_id = Uuid::new_v4();
        let session = |label: &str, client_id: &str| {
            let mut token = make_refresh_token(label);
            token.user_id = user_id;
            token.client_id = client_id.to_string();
            token
        };
        let session_a = session("session-a", "client-1");
        let session_b = session("session-b", "client-1");
        let session_c = session("session-c", "client-2");
        let legacy_session = session("legacy-session", "client-3");
        for token in [&session_a, &session_b, &session_c, &legacy_session] {
            store.save_refresh_token(token).await.unwrap();
        }

        let oauth_token_cache = empty_oauth_token_cache();
        let jwt_signer = Arc::new(
            oauth::McpJwtSigner::new(b"test-secret-key-at-least-32-bytes!!", "http://mcp.test")
                .unwrap(),
        );
        let oauth_state = Arc::new(OAuthState {
            store: store.clone(),
            http: reqwest::Client::new(),
            server_host: "http://mcp.test".to_string(),
            upstream_client_id: "upstream-client-id".to_string(),
            upstream_api_base_url: "http://127.0.0.1:1".to_string(),
            upstream_oauth_redirect_base_url: "http://127.0.0.1:1".to_string(),
            circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
            jwt_signer: jwt_signer.clone(),
            oauth_token_cache: oauth_token_cache.clone(),
        });
        let state = OAuthAuthState {
            store: store.clone(),
            api_key_cache: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(API_KEY_CACHE_SIZE).unwrap(),
            ))),
            oauth_token_cache: oauth_token_cache.clone(),
            token_store_circuit_breaker: oauth::circuit_breaker::create_oauth_circuit_breaker(),
            oauth_state: oauth_state.clone(),
        };
        let mcp = axum::Router::new()
            .route("/mcp", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state,
                require_oauth_auth,
            ));
        let oauth_app = oauth::oauth_router(oauth_state).layer(axum::Extension(
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 12345))),
        ));
        let access_token = |client_id: &str, rth: Option<&str>| {
            jwt_signer
                .sign_access_token(user_id, client_id, "api", None, None, rth)
                .unwrap()
                .0
        };
        let call_mcp = |token: String| {
            let mcp = mcp.clone();
            async move {
                let response = mcp
                    .oneshot(
                        Request::post("/mcp")
                            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let challenge = response
                    .headers()
                    .get(axum::http::header::WWW_AUTHENTICATE)
                    .map(|value| value.to_str().unwrap().to_string())
                    .unwrap_or_default();
                (status, challenge)
            }
        };
        let revoke = |form: String| {
            let oauth_app = oauth_app.clone();
            async move {
                oauth_app
                    .oneshot(
                        Request::post("/revoke")
                            .header(
                                axum::http::header::CONTENT_TYPE,
                                "application/x-www-form-urlencoded",
                            )
                            .body(Body::from(form))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
            }
        };
        let token_a = access_token("client-1", Some(&session_a.token_hash));
        let token_b = access_token("client-1", Some(&session_b.token_hash));
        let token_c = access_token("client-2", Some(&session_c.token_hash));
        let legacy_token = access_token("client-3", None);
        for token in [&token_a, &token_b, &token_c, &legacy_token] {
            assert_eq!(call_mcp(token.clone()).await.0, axum::http::StatusCode::OK);
        }
        let session_count = || async {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM mcp_oauth.refresh_tokens")
                .fetch_one(store.pool())
                .await
                .unwrap()
        };

        // An invalid token answers 200 and deletes nothing.
        for form in [
            "token=not-a-token".to_string(),
            format!("token={token_a}x&client_id=client-1"),
        ] {
            assert_eq!(revoke(form).await, axum::http::StatusCode::OK);
        }
        assert_eq!(session_count().await, 4);

        // A client can't revoke another client's access token.
        assert_eq!(
            revoke(format!("token={token_c}&client_id=client-1")).await,
            axum::http::StatusCode::OK
        );
        assert_eq!(session_count().await, 4);
        assert_eq!(
            call_mcp(token_c.clone()).await.0,
            axum::http::StatusCode::OK
        );

        // Revoking session A's access token signs A out at once on this pod, though its lookup
        // is cached; session B of the same user keeps working.
        assert_eq!(
            revoke(format!("token={token_a}&client_id=client-1")).await,
            axum::http::StatusCode::OK
        );
        let (status, challenge) = call_mcp(token_a).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        assert!(
            challenge.contains("Session has been revoked"),
            "unexpected challenge: {challenge}"
        );
        assert_eq!(call_mcp(token_b).await.0, axum::http::StatusCode::OK);
        assert_eq!(
            call_mcp(token_c.clone()).await.0,
            axum::http::StatusCode::OK
        );
        assert_eq!(session_count().await, 3);

        // Without a client_id, the token's own client is used.
        assert_eq!(
            revoke(format!("token={token_c}")).await,
            axum::http::StatusCode::OK
        );
        assert_eq!(
            call_mcp(token_c).await.0,
            axum::http::StatusCode::UNAUTHORIZED
        );

        // A legacy token without `rth` revokes the session the request check uses for it.
        assert_eq!(
            revoke(format!("token={legacy_token}&client_id=client-3")).await,
            axum::http::StatusCode::OK
        );
        assert_eq!(
            call_mcp(legacy_token).await.0,
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(session_count().await, 1);
    }

    #[tokio::test]
    async fn managed_agent_address_lists_tools_and_refuses_unknown() {
        let core = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/publishers/seren-agent/templates"))
            .and(header(
                axum::http::header::AUTHORIZATION,
                "Bearer upstream-access",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{
                    "slug": "sample-original",
                    "page_slug": "roxy-barlow",
                    "display_name": "Roxy Barlow",
                    "mcp_url": "https://mcp.serendb.com/employees/roxy-barlow",
                    "mcp_tools": [{
                        "name": "trace_wallet",
                        "title": "Trace a wallet",
                        "description": "Follow a wallet's funds.",
                        "input_schema": {
                            "type": "object",
                            "properties": {"address": {"type": "string"}},
                            "required": ["address"]
                        },
                        "message": "Trace the wallet {{address}}."
                    }]
                }, {
                    "slug": "sample-first", "page_slug": "sample-conflict"
                }, {
                    "slug": "sample-conflict", "page_slug": "sample-second"
                }]
            })))
            .mount(&core)
            .await;

        let state = unreachable_store_oauth_auth_state();
        for (metadata_path, expected_resource) in [
            (
                "/.well-known/oauth-protected-resource",
                "http://mcp.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource/mcp",
                "http://mcp.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource/employees/roxy-barlow",
                "http://mcp.test/employees/roxy-barlow",
            ),
        ] {
            let response = crate::oauth::oauth_router(state.oauth_state.clone())
                .oneshot(
                    Request::builder()
                        .uri(metadata_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let metadata: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(metadata["resource"], expected_resource, "{metadata_path}");
        }
        let user_id = Uuid::new_v4();
        let mut session = make_refresh_token("managed-agent-session");
        session.user_id = user_id;
        cache_refresh_token_lookup(&state.oauth_token_cache, &session.token_hash, &session).await;
        let (jwt, _) = state
            .oauth_state
            .jwt_signer
            .sign_access_token(
                user_id,
                "client-1",
                "api",
                None,
                None,
                Some(session.token_hash.as_str()),
            )
            .unwrap();

        let managed_agent_server =
            managed_agent::ManagedAgentMcpServer::new(&core.uri(), reqwest::Client::new());
        let app = axum::Router::new()
            .route(
                "/employees/{page_slug}",
                axum::routing::any_service(StreamableHttpService::new(
                    move || Ok(managed_agent_server.clone()),
                    Arc::new(NeverSessionManager::default()),
                    streamable_http_config(
                        vec!["localhost".to_string()],
                        tokio_util::sync::CancellationToken::new(),
                    ),
                )),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_oauth_auth,
            ))
            .layer(axum::middleware::from_fn(reject_unsupported_mcp_methods))
            .merge(crate::oauth::oauth_router(state.oauth_state.clone()));

        let call = |address: &str, bearer: Option<&str>, method: &str| {
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientInfo": {"name": "check", "version": "0"},
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            });
            let mut request = Request::builder()
                .method(axum::http::Method::POST)
                .uri(format!("http://localhost/employees/{address}"))
                .header(
                    axum::http::header::ACCEPT,
                    "application/json, text/event-stream",
                )
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", method);
            if let Some(bearer) = bearer {
                request = request.header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {bearer}"),
                );
            }
            request
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };
        let read = |response: axum::response::Response| async move {
            let body = axum::body::to_bytes(Body::new(response.into_body()), 256 * 1024)
                .await
                .unwrap();
            String::from_utf8(body.to_vec()).unwrap()
        };

        for (metadata_path, expected_resource) in [
            (
                "/.well-known/oauth-protected-resource",
                "http://mcp.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource/mcp",
                "http://mcp.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource/employees/roxy-barlow",
                "http://mcp.test/employees/roxy-barlow",
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(metadata_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let metadata: serde_json::Value = serde_json::from_str(&read(response).await).unwrap();
            assert_eq!(metadata["resource"], expected_resource, "{metadata_path}");
        }

        // An Employee's unsigned challenge names her own resource metadata.
        let response = app
            .clone()
            .oneshot(call("roxy-barlow", None, "tools/list"))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[axum::http::header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            challenge.contains(
                r#"resource_metadata="http://mcp.test/.well-known/oauth-protected-resource/employees/roxy-barlow""#
            ),
            "{challenge}"
        );

        // Signed, listed: the standard tools plus her declared one.
        let response = app
            .clone()
            .oneshot(call("roxy-barlow", Some(&jwt), "tools/list"))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = read(response).await;
        for tool in [
            r#""name":"give_task""#,
            r#""name":"get_report""#,
            r#""name":"hire""#,
            r#""name":"task_trace_wallet""#,
            r#""title":"Trace a wallet""#,
        ] {
            assert!(body.contains(tool), "{tool} missing from {body}");
        }

        // The original configured address still offers the same tools after a page rename.
        let response = app
            .clone()
            .oneshot(call("sample-original", Some(&jwt), "tools/list"))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let original = read(response).await;
        assert!(
            original.contains(r#""name":"task_trace_wallet""#),
            "{original}"
        );
        let response = app
            .clone()
            .oneshot(call("sample-conflict", Some(&jwt), "tools/list"))
            .await
            .unwrap();
        let conflict = read(response).await;
        assert!(conflict.contains("-32004"), "{conflict}");

        // Signed, unknown: -32004.
        let response = app
            .clone()
            .oneshot(call("nobody-here", Some(&jwt), "tools/list"))
            .await
            .unwrap();
        let body = read(response).await;
        assert!(body.contains("-32004"), "{body}");
        assert!(body.contains("No Employee at this address."), "{body}");
    }
}
