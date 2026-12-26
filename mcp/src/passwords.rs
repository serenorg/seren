//! Seren Passwords vault tools for the MCP server.
//!
//! Seren Passwords is an end-to-end-encrypted password manager: the server
//! stores only ciphertext plus public keys, and this process decrypts vault
//! contents client-side using a held KEM private key (agent-key mode) or
//! master-password-derived identity keys (local user mode).
//!
//! Secret material is never logged or emitted. Tool output is redact-by-default:
//! item bodies are returned only when `reveal == true`.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use etcetera::base_strategy::{BaseStrategy, choose_base_strategy};
use rmcp::ErrorData as McpError;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Extensions};
use rmcp::{tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use seren::DelegationPolicyRequestStatus;
use seren_secrets_crypto::keys::{
    IdentityKemKeypair, IdentityKemPrivateKey, IdentityKemPublicKey, IdentitySigningKeypair,
    IdentitySigningPrivateKey, VaultKey,
};
use seren_secrets_crypto::password_generator::PasswordRecipe;
use seren_secrets_crypto::prose;
use seren_secrets_crypto::protocol::agent_delegation_policy;
use seren_secrets_crypto::protocol::attachment::{
    decrypt_blob, decrypt_content_type, decrypt_filename, encrypt_blob, encrypt_content_type,
    encrypt_digest, encrypt_filename, generate_attachment_key, plaintext_digest,
    unwrap_attachment_key, wrap_attachment_key,
};
use seren_secrets_crypto::protocol::item::{
    ApiCredentialContent, ApiCredentialKind, ItemContent, LoginContent, LoginUrl,
    SecureNoteContent, decrypt_metadata_json, decrypt_tags, decrypt_title,
    encrypt_item_with_content_key, encrypt_metadata_json, encrypt_tags, encrypt_title,
    unwrap_item_content_key, wrap_item_content_key,
};
use seren_secrets_crypto::protocol::vault::{
    decrypt_vault_description, decrypt_vault_invitation_email, decrypt_vault_name,
    encrypt_vault_description, encrypt_vault_invitation_email, encrypt_vault_name,
    generate_vault_key, unwrap_vault_key, wrap_vault_key_for_identity,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::oauth::store::{
    HostedPasswordsAgent, HostedPasswordsAgentUpsert, PendingHostedPasswordsAgentRequest,
};
use crate::server::SerenMcpServer;

/// Idle timeout for a user-mode unlocked session before it is discarded.
pub(crate) const SESSION_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const MAX_ATTACHMENT_CIPHERTEXT_BYTES: usize = 100 * 1024 * 1024;
const MIN_MASTER_PASSWORD_LEN: usize = 8;
const PASSWORDS_EXPORT_FORMAT: &str = "seren-passwords-mcp-export";
const PASSWORDS_EXPORT_VERSION: u32 = 1;
const ATTACHMENT_URI_SCHEME: &str = "seren-secrets://attachment/";

const GRANT_RECONSENT_NEXT_STEP: &str = "Call passwords_request_access with force=true to open a new consent URL. Select every vault that should be accessible; the saved grant is replaced only after approval.";
const GRANT_RETRY_NEXT_STEP: &str = "Retry passwords_request_access later to verify the saved grant. Verification did not change it.";
const APPROVAL_FINISHING_NEXT_STEP: &str = "The owner approved this request, but Seren Passwords has not finished applying its vault grants. Nothing was saved or revoked. Call passwords_grant_status with this request_id again in a moment; passwords_request_access, including force=true, preserves this approval until its grants are applied.";
const EMPTY_APPROVAL_NEXT_STEP: &str = "The approval selected no vault; call passwords_request_access with force=true and select at least one vault.";
const REPLACEMENT_CLEANUP_NEXT_STEP: &str = "For a leftover identity, passwords_agents_freeze revokes every active agent identity, including the new grant; use it only when that is intended, then re-grant sessions that should remain active. For a leftover API key, verify its exact key ID and organization before using revoke_api_key; a matching name alone does not prove ownership. Cleanup is best effort; if finalization was interrupted, inspect prior identities and keys manually.";

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum HostedGrantUnusableReason {
    IdentityUnavailable,
    NoAccessibleVaults,
}

enum HostedGrantCheck {
    Usable {
        accessible: Vec<serde_json::Value>,
        inaccessible_vault_ids: Vec<Uuid>,
    },
    Unusable {
        reason: HostedGrantUnusableReason,
    },
    VerificationFailed {
        error: String,
    },
}

fn superseded_api_key_leftover(
    previous: &HostedPasswordsAgent,
) -> serde_json::Map<String, serde_json::Value> {
    let mut result = serde_json::Map::new();
    match (previous.api_key_id, previous.api_key_organization_id) {
        (Some(id), Some(organization_id)) => {
            result.insert("leftover_api_key_id".into(), serde_json::json!(id));
            result.insert(
                "leftover_api_key_organization_id".into(),
                serde_json::json!(organization_id),
            );
        }
        (id, _) if id.is_some() || previous.api_key.is_some() => {
            result.insert(
                "leftover_api_key_name".into(),
                serde_json::json!(format!(
                    "{} (seren-passwords hosted MCP)",
                    previous.display_name
                )),
            );
            if let Some(id) = id {
                result.insert("leftover_api_key_id".into(), serde_json::json!(id));
            }
        }
        _ => return result,
    }
    tracing::warn!(
        identity_id = %previous.identity_id,
        "Hosted grant finalized for the same identity with a previous API key remaining"
    );
    result.insert(
        "next_step".into(),
        serde_json::json!(REPLACEMENT_CLEANUP_NEXT_STEP),
    );
    result
}

fn grant_verification_failed(stage: &str, status: Option<u16>) -> HostedGrantCheck {
    // Upstream bodies, URLs and credentials must never enter this response.
    let suffix = status
        .map(|value| format!(" (HTTP {value})"))
        .unwrap_or_default();
    HostedGrantCheck::VerificationFailed {
        error: format!("Could not verify the saved grant: {stage} failed{suffix}."),
    }
}

/// The publisher gateway carries the Passwords response status inside its
/// envelope. A direct HTTP status comes from Seren Core itself; on a publisher
/// route it reflects the credential or routing, not Passwords state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PasswordsStatus {
    Producer(u16),
    Gateway(u16),
}

impl PasswordsStatus {
    fn code(self) -> u16 {
        match self {
            Self::Producer(code) | Self::Gateway(code) => code,
        }
    }
}

fn passwords_envelope_status(data: &serde_json::Value) -> Option<u16> {
    data.get("status")?
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
}

fn passwords_error_status<E>(error: &seren::Error<E>) -> Option<PasswordsStatus> {
    if let seren::Error::InvalidResponsePayload(bytes, _) = error {
        let envelope: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        return passwords_envelope_status(envelope.get("data")?).map(PasswordsStatus::Producer);
    }
    error
        .status()
        .map(|status| PasswordsStatus::Gateway(status.as_u16()))
}

/// Passwords confirms cleanup with `revoked: true`, or 404 for an absent identity. A JSON-valued response type also accepts the
/// gateway envelope as data, so the envelope status and body are checked first.
fn passwords_identity_revoke_confirmed(data: &serde_json::Value) -> bool {
    let Some(status) = passwords_envelope_status(data) else {
        return data.get("revoked").and_then(serde_json::Value::as_bool) == Some(true);
    };
    if status == 404 {
        return true;
    }
    let body = match data.get("body") {
        Some(serde_json::Value::String(raw)) => serde_json::from_str(raw).ok(),
        Some(body) => Some(body.clone()),
        None => None,
    };
    status == 200
        && body
            .as_ref()
            .and_then(|body| body.get("data")?.get("revoked")?.as_bool())
            == Some(true)
}

/// User-mode (master-password) unlocked session. Held in memory only and used
/// to rebuild a fresh `VaultClient` or sign local-only requests; expires after
/// idle TTL.
pub(crate) struct PasswordsSession {
    pub kem_private: IdentityKemPrivateKey,
    pub signing_private: IdentitySigningPrivateKey,
    pub last_activity: Instant,
}

/// Background reaper for a user-mode session: zeroize the in-memory key once it
/// has been idle past the TTL, even if no further tool call arrives to trigger
/// the lazy check. Exits as soon as the session is gone (expired here, expired
/// lazily, or explicitly locked), so each unlock needs only its own reaper.
pub(crate) async fn reap_idle_session(
    session: std::sync::Arc<tokio::sync::Mutex<Option<PasswordsSession>>>,
) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut guard = session.lock().await;
        let expired = match guard.as_ref() {
            Some(s) => s.last_activity.elapsed() > SESSION_IDLE_TTL,
            None => return,
        };
        if expired {
            *guard = None;
            return;
        }
    }
}

fn decode_builtin_passwords_tool_params<T>(
    tool_name: &str,
    args: serde_json::Map<String, serde_json::Value>,
) -> Result<T, McpError>
where
    T: DeserializeOwned,
{
    serde_json::from_value(serde_json::Value::Object(args))
        .map_err(|e| McpError::invalid_params(format!("{tool_name}: invalid tool_args: {e}"), None))
}

/// Provisioned agent identity loaded once at startup (agent-key mode).
pub(crate) struct PasswordsAgentIdentity {
    pub api_key: Zeroizing<String>,
    pub kem_private: IdentityKemPrivateKey,
}

/// On-disk agent key file written by the seren CLI `passwords agent provision`.
///
/// Mirrors the CLI `AgentKeyFile`. Only `api_key` and `kem_private` are used
/// here; the rest are deserialized so the file shape matches exactly.
#[derive(Deserialize)]
struct AgentKeyFile {
    #[allow(dead_code)]
    identity_id: Uuid,
    #[allow(dead_code)]
    display_name: String,
    kem_private: String,
    signing_private: String,
    api_key: String,
    #[allow(dead_code)]
    granted_vaults: Vec<serde_json::Value>,
}

/// Locate the agent key directory used by the seren CLI.
fn agent_key_dir() -> Option<std::path::PathBuf> {
    Some(
        choose_base_strategy()
            .ok()?
            .config_dir()
            .join("seren")
            .join("passwords")
            .join("agents"),
    )
}

/// Load a provisioned agent identity for agent-key mode, if exactly one is
/// available (or one is selected via `SEREN_PASSWORDS_AGENT_ID`).
///
/// Returns `None` when no agent key is configured. Parse/decode failures are
/// logged to stderr (safe; not the JSON-RPC stream) and treated as absent.
pub(crate) fn load_agent_identity() -> Option<Arc<PasswordsAgentIdentity>> {
    let dir = agent_key_dir()?;
    let entries = std::fs::read_dir(&dir).ok()?;

    let mut key_files: Vec<std::path::PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();

    let target = match std::env::var("SEREN_PASSWORDS_AGENT_ID") {
        Ok(id) if !id.trim().is_empty() => {
            let id = id.trim();
            // The selector is a UUID, not a path fragment.
            if Uuid::parse_str(id).is_err() {
                tracing::warn!(
                    "SEREN_PASSWORDS_AGENT_ID is not a valid agent id; ignoring agent key selection"
                );
                return None;
            }
            dir.join(format!("{id}.json"))
        }
        _ => match key_files.len() {
            0 => return None,
            1 => key_files.pop()?,
            _ => {
                tracing::warn!(
                    "multiple seren-passwords agent keys found; set SEREN_PASSWORDS_AGENT_ID to select one"
                );
                return None;
            }
        },
    };

    let raw = match std::fs::read_to_string(&target) {
        Ok(contents) => Zeroizing::new(contents),
        Err(e) => {
            tracing::warn!("failed to read seren-passwords agent key file: {}", e);
            return None;
        }
    };

    let key_file: AgentKeyFile = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::warn!("failed to parse seren-passwords agent key file: {}", e);
            return None;
        }
    };

    let AgentKeyFile {
        kem_private,
        signing_private,
        api_key,
        ..
    } = key_file;
    let kem_private = Zeroizing::new(kem_private);
    let _signing_private = Zeroizing::new(signing_private);
    let api_key = Zeroizing::new(api_key);

    let kem_bytes = match BASE64.decode(kem_private.as_bytes()) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) => {
            tracing::warn!("failed to decode seren-passwords agent KEM key: {}", e);
            return None;
        }
    };

    let kem_private = match IdentityKemPrivateKey::from_slice(&kem_bytes) {
        Ok(key) => key,
        Err(e) => {
            tracing::warn!("invalid seren-passwords agent KEM key: {}", e);
            return None;
        }
    };

    Some(Arc::new(PasswordsAgentIdentity {
        api_key,
        kem_private,
    }))
}

// ============================================================================
// Tool parameter types
// ============================================================================

/// Parameters for listing items in a vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemsListParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
}

/// Parameters for fetching a single item.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemGetParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// When true, include the decrypted item content. Defaults to false.
    pub reveal: Option<bool>,
}

/// Parameters for creating an item. The secret fields (`password`, `key`,
/// `body`) are the data being stored; they are never logged or emitted.
#[derive(Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemCreateParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item kind: "login", "api_credential", or "secure_note".
    pub kind: String,
    /// Display title for the item.
    pub title: String,
    /// Optional tags.
    pub tags: Option<Vec<String>>,
    /// Mark the item as sensitive. Defaults to false.
    pub sensitive: Option<bool>,
    /// Login username (login kind).
    pub username: Option<String>,
    /// Login password (login kind, required).
    pub password: Option<String>,
    /// Associated URLs (login kind).
    pub urls: Option<Vec<String>>,
    /// API credential secret value (api_credential kind, required).
    pub key: Option<String>,
    /// API credential kind (api_credential kind). Defaults to "api_key".
    pub credential_kind: Option<String>,
    /// Secure note body (secure_note kind, required).
    pub body: Option<String>,
    /// Free-form notes (login and api_credential kinds).
    pub notes: Option<String>,
}

/// Parameters for updating an item. Only the provided content fields are
/// changed; the rest are preserved. The secret fields are never logged.
#[derive(Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemUpdateParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// New title. When omitted, the existing title is preserved.
    pub title: Option<String>,
    /// New tags. When omitted, the existing tags are preserved.
    pub tags: Option<Vec<String>>,
    /// New sensitive flag. When omitted, the existing flag is preserved.
    pub sensitive: Option<bool>,
    /// New login username (login kind).
    pub username: Option<String>,
    /// New login password (login kind).
    pub password: Option<String>,
    /// New associated URLs (login kind).
    pub urls: Option<Vec<String>>,
    /// New API credential secret value (api_credential kind).
    pub key: Option<String>,
    /// New API credential kind (api_credential kind).
    pub credential_kind: Option<String>,
    /// New secure note body (secure_note kind).
    pub body: Option<String>,
    /// New free-form notes (login and api_credential kinds).
    pub notes: Option<String>,
}

/// Parameters for deleting an item.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemDeleteParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
}

/// Parameters for restoring a previously deleted item.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemRestoreParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
}

/// Parameters for copying an item into another vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemCopyParams {
    /// Source vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// Destination vault ID (UUID).
    pub target_vault_id: Uuid,
}

/// Parameters for moving an item into another vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsItemMoveParams {
    /// Source vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// Destination vault ID (UUID).
    pub target_vault_id: Uuid,
}

/// Parameters for listing attachments on an item.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsAttachmentListParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
}

/// Parameters for uploading an encrypted attachment to an item.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsAttachmentUploadParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// Stored filename.
    pub filename: String,
    /// Stored content type. Omit when unknown; a present value must be nonempty.
    pub content_type: Option<String>,
    /// Plaintext attachment content, base64 encoded.
    pub content_base64: String,
}

/// Parameters for fetching or deleting an attachment.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsAttachmentIdParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Item ID (UUID).
    pub item_id: Uuid,
    /// Attachment ID (UUID).
    pub attachment_id: Uuid,
}

#[derive(Debug, Serialize)]
struct DecryptedAttachmentMetadata {
    attachment_id: Uuid,
    item_id: Uuid,
    filename: String,
    content_type: Option<String>,
    size_bytes: i64,
    created_at: jiff::Timestamp,
}

#[derive(Debug, Serialize)]
struct DecryptedAttachmentOutput {
    attachment: DecryptedAttachmentMetadata,
    content_base64: String,
    content_bytes: usize,
}

struct AttachmentMetadataFields<'a> {
    attachment_id: Uuid,
    filename_ciphertext: &'a str,
    content_type_ciphertext: &'a str,
    response_item_id: Uuid,
    size_bytes: i64,
    created_at: jiff::Timestamp,
}

/// Parameters for the local password generator. No vault access; the generated
/// value is returned to the caller and never stored or logged.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsGeneratePasswordParams {
    /// Generator mode: "random" (default), "passphrase", or "hex".
    pub mode: Option<String>,
    /// Random/hex length in characters. Random defaults to 20 (range 8..=256);
    /// hex defaults to 32 and must be even (range 2..=512).
    pub length: Option<u32>,
    /// Include uppercase letters (random mode). Defaults to true.
    pub upper: Option<bool>,
    /// Include lowercase letters (random mode). Defaults to true.
    pub lower: Option<bool>,
    /// Include digits (random mode). Defaults to true.
    pub digits: Option<bool>,
    /// Include symbols (random mode). Defaults to true.
    pub symbols: Option<bool>,
    /// Word count (passphrase mode). Defaults to 5 (range 4..=16).
    pub word_count: Option<u32>,
    /// Word separator (passphrase mode). Defaults to "-".
    pub separator: Option<char>,
    /// Capitalize the first letter of each word (passphrase mode). Defaults to true.
    pub capitalize_first: Option<bool>,
}

/// Parameters for opening hosted MCP vault-access consent.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsRequestAccessParams {
    /// Display name shown to the user in the grant page.
    pub display_name: Option<String>,
    /// Force a new consent URL even if this hosted MCP session already has a stored agent.
    pub force: Option<bool>,
}

/// Parameters for polling a hosted MCP vault-access request.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsGrantStatusParams {
    /// Request ID returned by `passwords_request_access`.
    pub request_id: Uuid,
}

/// Parameters for listing password-vault audit events.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsAuditEventsListParams {
    /// Filter by exact audit action.
    pub action: Option<String>,
    /// Filter by actor identity id.
    pub actor_identity_id: Option<Uuid>,
    /// Filter by target kind.
    pub target_kind: Option<String>,
    /// Filter by target id.
    pub target_id: Option<Uuid>,
    /// Start timestamp, for example 2030-01-01T00:00:00Z.
    pub from: Option<String>,
    /// End timestamp, for example 2030-01-01T23:59:59Z.
    pub to: Option<String>,
    /// Maximum events to return. Defaults to the server default.
    pub limit: Option<i64>,
    /// Pagination offset. Defaults to the server default.
    pub offset: Option<i64>,
}

/// Parameters for archiving a vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultArchiveParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
}

/// Parameters for creating a vault. Local user-mode only.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultCreateParams {
    /// Vault name.
    pub name: String,
    /// Optional vault description.
    pub description: Option<String>,
    /// Approval policy for reads. Defaults to server behavior.
    pub requires_approval: Option<seren::VaultApprovalMode>,
}

/// Parameters for initiating vault key rotation.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultRotateInitiateParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
}

/// Parameters for completing vault key rotation. Local user-mode only.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultRotateCompleteParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Existing rotation token. Omit to initiate and complete in one call.
    pub rotation_token: Option<Uuid>,
}

/// Parameters for canceling vault key rotation.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultRotateCancelParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Rotation token returned by initiate.
    pub rotation_token: Uuid,
}

/// Parameters for exporting a vault's decrypted item data.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultExportParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Exclude attachments from the plaintext export. Defaults to false.
    pub exclude_attachments: Option<bool>,
}

/// One plaintext item in the Seren Passwords MCP export format.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsImportItem {
    /// Item title.
    pub title: String,
    /// Item tags.
    pub tags: Option<Vec<String>>,
    /// Whether the item is sensitive.
    pub sensitive: Option<bool>,
    /// Whether the item should be marked as a favorite.
    pub favorite: Option<bool>,
    /// Serialized `ItemContent` value from `passwords_vault_export`.
    pub content: serde_json::Value,
    /// Attachments exported with this item.
    pub attachments: Option<Vec<PasswordsImportAttachment>>,
}

/// One plaintext attachment in the Seren Passwords MCP export format.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsImportAttachment {
    /// Source attachment ID from the export.
    pub attachment_id: Option<Uuid>,
    /// Plaintext filename.
    pub filename: String,
    /// Plaintext content type, or null when absent.
    pub content_type: Option<String>,
    /// Decoded byte length for `content_base64`.
    pub size_bytes: usize,
    /// Base64-encoded plaintext attachment bytes.
    pub content_base64: String,
}

struct PasswordsPreparedImportAttachment {
    attachment_id: Uuid,
    filename: String,
    content_type: Option<String>,
    size_bytes: usize,
    content_base64: String,
}

/// Parameters for importing plaintext item data into a vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultImportParams {
    /// Vault ID (UUID). Optional when exactly one vault is available.
    pub vault_id: Option<Uuid>,
    /// Export format marker from passwords_vault_export.
    pub format: Option<String>,
    /// Export format version from passwords_vault_export.
    pub version: Option<u32>,
    /// Whether the export includes attachments.
    pub attachments_included: Option<bool>,
    /// Attachment count declared by the export.
    pub attachment_count: Option<usize>,
    /// Attachment byte count declared by the export.
    pub attachment_bytes: Option<usize>,
    /// Items to import.
    pub items: Vec<PasswordsImportItem>,
}

/// Password vault access level.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasswordsAccessLevel {
    Read,
    Write,
    Admin,
}

impl From<PasswordsAccessLevel> for seren::AccessLevel {
    fn from(value: PasswordsAccessLevel) -> Self {
        match value {
            PasswordsAccessLevel::Read => seren::AccessLevel::Read,
            PasswordsAccessLevel::Write => seren::AccessLevel::Write,
            PasswordsAccessLevel::Admin => seren::AccessLevel::Admin,
        }
    }
}

/// Parameters for updating encrypted vault display metadata.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsVaultUpdateParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// New vault name. Omit to leave unchanged.
    pub name: Option<String>,
    /// New vault description. Empty string clears it; omit to leave unchanged.
    pub description: Option<String>,
}

/// Target for a password approval request.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasswordsApprovalTargetKind {
    Vault,
    Item,
}

impl From<PasswordsApprovalTargetKind> for seren::ApprovalTargetKind {
    fn from(value: PasswordsApprovalTargetKind) -> Self {
        match value {
            PasswordsApprovalTargetKind::Vault => seren::ApprovalTargetKind::Vault,
            PasswordsApprovalTargetKind::Item => seren::ApprovalTargetKind::Item,
        }
    }
}

/// Parameters for requesting approval for a vault or item target.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsApprovalRequestParams {
    /// Target kind: "vault" or "item".
    pub target_kind: PasswordsApprovalTargetKind,
    /// Target vault or item ID.
    pub target_id: Uuid,
    /// Seconds before the approval request expires. Defaults to server behavior.
    pub timeout_seconds: Option<i32>,
}

/// Parameters for fetching or denying a password approval request.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsApprovalIdParams {
    /// Approval request ID.
    pub approval_id: Uuid,
}

/// Parameters for listing memberships in a vault.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsMembershipsListParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
}

/// Parameters for revoking a vault membership.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsMembershipRevokeParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Identity ID to revoke from the vault.
    pub identity_id: Uuid,
}

/// Parameters for granting vault membership.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsMembershipGrantParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Identity ID to grant.
    pub identity_id: Uuid,
    /// Access level to grant.
    pub access_level: PasswordsAccessLevel,
}

/// Parameters for changing an active vault membership's access level.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsMembershipUpdateParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Identity ID whose access level to change.
    pub identity_id: Uuid,
    /// New access level.
    pub access_level: PasswordsAccessLevel,
}

/// Parameters for creating a vault invitation.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsInvitationCreateParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Invitee email address.
    pub email: String,
    /// Access level granted after completion.
    pub access_level: PasswordsAccessLevel,
    /// Hours until expiration. Omit for server default.
    pub expires_in_hours: Option<i64>,
}

/// Parameters for listing invitations.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsInvitationsListParams {
    /// Vault ID (UUID). Omit to list pending invitations for the caller.
    pub vault_id: Option<Uuid>,
}

/// Parameters for redeeming an invitation token.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsInvitationRedeemParams {
    /// Invitation token.
    pub token: String,
    /// Recipient email address. Required for cross-organization invitations.
    pub email: Option<String>,
}

/// Parameters for completing a redeemed invitation. Local user-mode only.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsInvitationCompleteParams {
    /// Vault ID (UUID).
    pub vault_id: Uuid,
    /// Invitation ID to complete.
    pub invitation_id: Uuid,
}

/// Parameters for listing outbound live shares.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsSharesOutboundListParams {
    /// Vault ID (UUID). Omit to list all outbound shares visible to the caller.
    pub vault_id: Option<Uuid>,
}

/// Parameters for fetching or revoking a live share.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PasswordsShareIdParams {
    /// Share ID.
    pub share_id: Uuid,
}

// ============================================================================
// Read tools (named router so it merges with the primary tool router)
// ============================================================================

#[tool_router(router = passwords_tool_router, vis = "pub(crate)")]
impl SerenMcpServer {
    async fn select_passwords_vault(
        &self,
        client: &seren_secrets_resolver::VaultClient,
        vault_id: Option<Uuid>,
    ) -> Result<seren_secrets_resolver::vault::DecryptedVault, McpError> {
        let next_step = self.passwords_vault_access_next_step().await;
        select_vault(client, vault_id, next_step).await
    }

    async fn verify_hosted_grant_access(
        &self,
        extensions: &Extensions,
        agent: &HostedPasswordsAgent,
    ) -> HostedGrantCheck {
        if self.validate_passwords_endpoint().is_err() {
            return grant_verification_failed("endpoint validation", None);
        }
        let (bearer, kem_private) = match self.hosted_passwords_agent_auth(extensions, agent) {
            Ok(auth) => auth,
            Err(_) => return grant_verification_failed("stored credential decoding", None),
        };
        let api = match self.passwords_api_client_for_bearer(&bearer, extensions) {
            Ok(api) => api,
            Err(_) => return grant_verification_failed("identity client setup", None),
        };
        let saved_agent_key = matches!(
            crate::server::hosted_passwords_credential_subject_from_extensions(extensions),
            Ok(crate::oauth::store::HostedPasswordsCredentialSubject::User)
        );
        let response = api.identity_get_me().await;
        let status = response.as_ref().err().and_then(passwords_error_status);
        // Passwords reports a missing, revoked or foreign agent identity as 404.
        // This establishes unavailability, not a specific revocation cause.
        // Gateway errors and every other status leave verification inconclusive.
        if status == Some(PasswordsStatus::Producer(404)) && saved_agent_key {
            return HostedGrantCheck::Unusable {
                reason: HostedGrantUnusableReason::IdentityUnavailable,
            };
        }
        let identity = match passwords_gateway_data(response).await {
            Ok(response) => response.data,
            Err(_) => {
                return grant_verification_failed(
                    "identity lookup",
                    status.map(PasswordsStatus::code),
                );
            }
        };
        if identity.identity_id != agent.identity_id
            || Some(identity.owner_user_id)
                != crate::server::extract_user_id_from_extensions(extensions)
        {
            return grant_verification_failed("saved identity binding", None);
        }
        let client = match self.passwords_vault_client_for_credential(
            bearer,
            kem_private,
            identity.identity_id,
        ) {
            Ok(client) => client,
            Err(_) => return grant_verification_failed("vault client setup", None),
        };
        let vaults = match client.list_vaults().await {
            Ok(vaults) => vaults,
            Err(error) => {
                let status = match error {
                    seren_secrets_resolver::ResolverError::ServerError { status, .. } => {
                        Some(status)
                    }
                    _ => None,
                };
                return grant_verification_failed("vault listing", status);
            }
        };
        if vaults.is_empty() {
            return HostedGrantCheck::Unusable {
                reason: HostedGrantUnusableReason::NoAccessibleVaults,
            };
        }
        let Some(saved) = agent.granted_vaults.as_array() else {
            return grant_verification_failed("saved vault metadata decoding", None);
        };
        let Some(saved): Option<Vec<Uuid>> = saved
            .iter()
            .map(|vault| vault.get("vault_id")?.as_str()?.parse().ok())
            .collect()
        else {
            return grant_verification_failed("saved vault metadata decoding", None);
        };
        let inaccessible_vault_ids = saved
            .into_iter()
            .filter(|id| !vaults.iter().any(|vault| vault.vault_id == *id))
            .collect();
        let accessible = vaults
            .into_iter()
            .map(|vault| serde_json::json!({"vault_id": vault.vault_id, "name": vault.name}))
            .collect();
        HostedGrantCheck::Usable {
            accessible,
            inaccessible_vault_ids,
        }
    }

    pub(crate) async fn call_builtin_passwords_tool(
        &self,
        tool_name: &str,
        tool_args: Option<serde_json::Map<String, serde_json::Value>>,
        extensions: Extensions,
    ) -> Option<Result<CallToolResult, McpError>> {
        let args = tool_args.unwrap_or_default();
        match tool_name {
            "passwords_vaults_list" => {
                if !args.is_empty() {
                    return Some(Err(McpError::invalid_params(
                        "passwords_vaults_list does not accept tool_args",
                        None,
                    )));
                }
                Some(self.passwords_vaults_list(extensions).await)
            }
            "passwords_items_list" => {
                let params = match decode_builtin_passwords_tool_params(tool_name, args) {
                    Ok(params) => params,
                    Err(err) => return Some(Err(err)),
                };
                Some(
                    self.passwords_items_list(Parameters(params), extensions)
                        .await,
                )
            }
            "passwords_item_get" => {
                let params = match decode_builtin_passwords_tool_params(tool_name, args) {
                    Ok(params) => params,
                    Err(err) => return Some(Err(err)),
                };
                Some(
                    self.passwords_item_get(Parameters(params), extensions)
                        .await,
                )
            }
            _ => None,
        }
    }

    #[tool(
        description = "Start hosted Seren Passwords access setup and return a browser consent URL",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_request_access(
        &self,
        Parameters(params): Parameters<PasswordsRequestAccessParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if self.passwords_local_mode {
            return Err(McpError::invalid_request(
                "passwords_request_access is only available in hosted MCP mode",
                None,
            ));
        }
        let store = self.passwords_hosted_store.as_ref().ok_or_else(|| {
            McpError::invalid_request("Hosted passwords storage is not configured", None)
        })?;
        let user_id =
            crate::server::extract_user_id_from_extensions(&extensions).ok_or_else(|| {
                McpError::invalid_request(
                    "Missing authenticated user for hosted vault access",
                    None,
                )
            })?;
        let credential_subject =
            crate::server::hosted_passwords_credential_subject_from_extensions(&extensions)?;
        let credential_subject_key = credential_subject.storage_key();
        let force = params.force == Some(true);
        store
            .delete_expired_pending_hosted_passwords_agents()
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        // An outstanding request the owner already approved comes first, with or
        // without force: superseding it would make the server revoke that approval.
        let mut outstanding = None;
        let mut finalized = None;
        if let Some(pending) = store
            .get_pending_hosted_passwords_agent_for_subject(user_id, &credential_subject_key)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?
        {
            let record = self
                .get_passwords_delegation_request(&extensions, pending.request_id)
                .await?;
            if record.request_id != pending.request_id || record.user_id != user_id {
                return Err(McpError::internal_error(
                    "Hosted access request identity mismatch",
                    None,
                ));
            }
            match record.status {
                HostedDelegationStatus::Applied => {
                    // Finalization checks the claimed keys against the record.
                    let result = self
                        .finalize_applied_hosted_grant(
                            &extensions,
                            store,
                            user_id,
                            &credential_subject,
                            &record,
                        )
                        .await?;
                    if !force {
                        return Ok(CallToolResult::success(vec![crate::server::json_content(
                            &result,
                        )?]));
                    }
                    finalized = Some(result);
                }
                HostedDelegationStatus::Approved => {
                    return Ok(CallToolResult::success(vec![crate::server::json_content(
                        &approval_finishing_result(&record),
                    )?]));
                }
                _ => outstanding = Some((pending, record)),
            }
        }
        if !force
            && let Some(agent) = store
                .get_hosted_passwords_agent(user_id, &credential_subject_key)
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?
        {
            let result = match self.verify_hosted_grant_access(&extensions, &agent).await {
                HostedGrantCheck::Usable {
                    accessible,
                    inaccessible_vault_ids,
                } => serde_json::json!({
                    "status": "already_granted",
                    "access": if inaccessible_vault_ids.is_empty() { "full" } else { "partial" },
                    "accessible_vaults": accessible,
                    "inaccessible_vault_ids": inaccessible_vault_ids,
                    "identity_id": agent.identity_id,
                    "display_name": agent.display_name,
                    "granted_vaults": agent.granted_vaults,
                    "next_step": GRANT_RECONSENT_NEXT_STEP,
                }),
                HostedGrantCheck::Unusable { reason } => serde_json::json!({
                    "status": "grant_unusable", "reason": reason,
                    "identity_id": agent.identity_id, "display_name": agent.display_name,
                    "granted_vaults": agent.granted_vaults, "next_step": GRANT_RECONSENT_NEXT_STEP,
                }),
                HostedGrantCheck::VerificationFailed { error } => serde_json::json!({
                    "status": "verification_failed", "error": error, "next_step": GRANT_RETRY_NEXT_STEP,
                }),
            };
            return Ok(CallToolResult::success(vec![crate::server::json_content(
                &result,
            )?]));
        }
        let mut supersedes_request_id = None;
        if let Some((pending, record)) = outstanding {
            match pending_hosted_access_action(
                force,
                record.status,
                pending.consent_capability.is_some(),
            ) {
                PendingHostedAccessAction::Replace => {
                    supersedes_request_id = Some(pending.request_id);
                }
                PendingHostedAccessAction::ReturnConsent => {
                    let consent_url = hosted_passwords_consent_url(
                        pending
                            .consent_capability
                            .as_deref()
                            .ok_or_else(hosted_passwords_missing_capability_error)?,
                    )?;
                    return Ok(CallToolResult::success(vec![crate::server::json_content(
                        &serde_json::json!({
                            "status": record.status,
                            "request_id": record.request_id,
                            "consent_url": consent_url,
                            "expires_at": record.expires_at,
                        }),
                    )?]));
                }
            }
        }

        let display_name = params
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("Hosted MCP agent");
        if display_name.chars().count() > 128 {
            return Err(McpError::invalid_request(
                "display_name must be 1..=128 characters",
                None,
            ));
        }

        let request_id = Uuid::new_v4();
        let kem = IdentityKemKeypair::generate();
        let signing = IdentitySigningKeypair::generate();
        let kem_public = BASE64.encode(kem.public.as_bytes());
        let signing_public = BASE64.encode(signing.public.as_bytes());
        let kem_private = Zeroizing::new(BASE64.encode(kem.private.as_bytes()));
        let local_expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        // Preserve the pending key and capability until Seren Secrets accepts the replacement.
        if supersedes_request_id.is_none() {
            let saved = store
                .save_pending_hosted_passwords_agent(PendingHostedPasswordsAgentRequest {
                    expected_request_id: None,
                    user_id,
                    credential_subject: &credential_subject_key,
                    request_id,
                    display_name,
                    kem_public: &kem_public,
                    signing_public: &signing_public,
                    kem_private: &kem_private,
                    consent_capability: None,
                    expires_at: local_expires_at,
                })
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            if !saved {
                return Err(McpError::invalid_request(
                    "Hosted access request changed. Check its current status before retrying.",
                    None,
                ));
            }
        }

        let created = match self
            .create_passwords_delegation_request(
                &extensions,
                HostedVaultAccessCreate {
                    request_id,
                    user_id,
                    display_name,
                    kem_public: &kem_public,
                    signing_public: &signing_public,
                    supersedes_request_id,
                },
            )
            .await
        {
            Ok(record) => record,
            Err(err) => {
                let _ = store
                    .delete_pending_hosted_passwords_agent(
                        user_id,
                        &credential_subject_key,
                        request_id,
                    )
                    .await;
                return Err(err);
            }
        };
        let saved = store
            .save_pending_hosted_passwords_agent(PendingHostedPasswordsAgentRequest {
                expected_request_id: Some(supersedes_request_id.unwrap_or(request_id)),
                user_id,
                credential_subject: &credential_subject_key,
                request_id,
                display_name,
                kem_public: &kem_public,
                signing_public: &signing_public,
                kem_private: &kem_private,
                consent_capability: Some(&created.consent_capability),
                expires_at: created.expires_at,
            })
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !saved {
            return Err(McpError::invalid_request(
                "Hosted access request changed. Check its current status before retrying.",
                None,
            ));
        }

        let consent_url = hosted_passwords_consent_url(&created.consent_capability)?;
        let mut result = serde_json::json!({
            "status": "pending",
            "request_id": created.request_id,
            "consent_url": consent_url,
            "expires_at": created.expires_at,
        });
        if let Some(finalized) = finalized {
            // The approved request was saved first, so the replacement keeps that
            // grant working until the new request is approved.
            result["finalized_request"] = finalized;
        }
        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Check a hosted Seren Passwords access request and finalize it after browser approval",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_grant_status(
        &self,
        Parameters(params): Parameters<PasswordsGrantStatusParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let store = self.passwords_hosted_store.as_ref().ok_or_else(|| {
            McpError::invalid_request("Hosted passwords storage is not configured", None)
        })?;
        let user_id =
            crate::server::extract_user_id_from_extensions(&extensions).ok_or_else(|| {
                McpError::invalid_request(
                    "Missing authenticated user for hosted vault access",
                    None,
                )
            })?;
        let credential_subject =
            crate::server::hosted_passwords_credential_subject_from_extensions(&extensions)?;
        let credential_subject_key = credential_subject.storage_key();
        store
            .delete_expired_pending_hosted_passwords_agents()
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let pending = store
            .get_pending_hosted_passwords_agent(user_id, &credential_subject_key, params.request_id)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?
            .ok_or_else(|| McpError::invalid_request("Hosted access request not found", None))?;

        let record = self
            .get_passwords_delegation_request(&extensions, params.request_id)
            .await?;
        // The delegation record is a server-supplied value: pin it to this exact
        // request and authenticated user before minting/storing a credential
        // against record.identity_id.
        if record.request_id != params.request_id || record.user_id != user_id {
            return Err(McpError::internal_error(
                "Hosted access request identity mismatch",
                None,
            ));
        }
        if record.agent_kem_public != pending.kem_public
            || record.agent_signing_public != pending.signing_public
        {
            return Err(McpError::internal_error(
                "Hosted access request binding mismatch",
                None,
            ));
        }

        match record.status {
            HostedDelegationStatus::Pending => {
                let consent_url = hosted_passwords_consent_url(
                    pending
                        .consent_capability
                        .as_deref()
                        .ok_or_else(hosted_passwords_missing_capability_error)?,
                )?;
                Ok(CallToolResult::success(vec![crate::server::json_content(
                    &serde_json::json!({
                        "status": "pending",
                        "request_id": record.request_id,
                        "consent_url": consent_url,
                        "expires_at": record.expires_at,
                    }),
                )?]))
            }
            HostedDelegationStatus::Denied | HostedDelegationStatus::Expired => {
                store
                    .delete_pending_hosted_passwords_agent(
                        user_id,
                        &credential_subject_key,
                        params.request_id,
                    )
                    .await
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::success(vec![crate::server::json_content(
                    &serde_json::json!({
                        "status": &record.status,
                        "request_id": record.request_id,
                    }),
                )?]))
            }
            HostedDelegationStatus::Approved => {
                Ok(CallToolResult::success(vec![crate::server::json_content(
                    &approval_finishing_result(&record),
                )?]))
            }
            HostedDelegationStatus::Applied => {
                let result = self
                    .finalize_applied_hosted_grant(
                        &extensions,
                        store,
                        user_id,
                        &credential_subject,
                        &record,
                    )
                    .await?;
                Ok(CallToolResult::success(vec![crate::server::json_content(
                    &result,
                )?]))
            }
        }
    }

    /// Saves the agent for a request the server reports as applied, then cleans
    /// up the grant it replaces. Callers must have pinned `record` to this user.
    async fn finalize_applied_hosted_grant(
        &self,
        extensions: &Extensions,
        store: &crate::oauth::store::TokenStore,
        user_id: Uuid,
        credential_subject: &crate::oauth::store::HostedPasswordsCredentialSubject,
        record: &HostedDelegationSnapshot,
    ) -> Result<serde_json::Value, McpError> {
        let credential_subject_key = credential_subject.storage_key();
        let identity_id = record.identity_id.ok_or_else(|| {
            McpError::internal_error("Approved delegation is missing identity id", None)
        })?;
        let claimed = store
            .claim_pending_hosted_passwords_agent(
                user_id,
                &credential_subject_key,
                record.request_id,
            )
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?
            .ok_or_else(|| {
                McpError::invalid_request("Hosted access request is already being finalized", None)
            })?;
        if record.agent_kem_public != claimed.request.kem_public
            || record.agent_signing_public != claimed.request.signing_public
        {
            return Err(McpError::internal_error(
                "Hosted access request binding mismatch",
                None,
            ));
        }
        let granted_vaults = serde_json::Value::Array(
            record
                .granted_vault_ids
                .iter()
                .map(|vault_id| serde_json::json!({ "vault_id": vault_id }))
                .collect(),
        );
        let previous = store
            .get_hosted_passwords_agent(user_id, &credential_subject_key)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        // Earlier finalizations could save a grant without removing its request.
        // Reuse that credential while completing the current claim atomically.
        let already_saved = previous.as_ref().is_some_and(|previous| {
            previous.identity_id == identity_id
                && previous.kem_private.as_str() == claimed.request.kem_private.as_str()
                && previous.display_name == record.display_name
                && previous.granted_vaults == granted_vaults
                && (credential_subject.is_user_api_key() || previous.api_key.is_some())
        });
        let api_key = if credential_subject.is_user_api_key() || already_saved {
            None
        } else {
            Some(
                self.mint_hosted_passwords_agent_key(extensions, identity_id, &record.display_name)
                    .await?,
            )
        };
        let saved = previous.as_ref().filter(|_| already_saved);
        let completed = store
            .complete_pending_hosted_passwords_agent(
                HostedPasswordsAgentUpsert {
                    user_id,
                    credential_subject: &credential_subject_key,
                    identity_id,
                    display_name: &record.display_name,
                    kem_private: &claimed.request.kem_private,
                    api_key: api_key
                        .as_ref()
                        .map(|(key, _, _)| key.as_str())
                        .or_else(|| {
                            saved.and_then(|agent| agent.api_key.as_deref().map(String::as_str))
                        }),
                    api_key_id: api_key
                        .as_ref()
                        .map(|(_, id, _)| *id)
                        .or_else(|| saved.and_then(|agent| agent.api_key_id)),
                    api_key_organization_id: api_key
                        .as_ref()
                        .map(|(_, _, org)| *org)
                        .or_else(|| saved.and_then(|agent| agent.api_key_organization_id)),
                    granted_vaults: &granted_vaults,
                },
                record.request_id,
                claimed.finalizing_at,
            )
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !completed {
            return Err(McpError::invalid_request(
                "Hosted access request finalization claim was replaced",
                None,
            ));
        }
        let mut result = serde_json::json!({
            "status": "granted",
            "request_id": record.request_id,
            "identity_id": identity_id,
            "granted_vault_ids": record.granted_vault_ids,
        });
        if already_saved {
            let next_step = if record.granted_vault_ids.is_empty() {
                format!("{EMPTY_APPROVAL_NEXT_STEP} {REPLACEMENT_CLEANUP_NEXT_STEP}")
            } else {
                REPLACEMENT_CLEANUP_NEXT_STEP.to_owned()
            };
            result["next_step"] = serde_json::json!(next_step);
            return Ok(result);
        }
        if record.granted_vault_ids.is_empty() {
            result["next_step"] = serde_json::json!(EMPTY_APPROVAL_NEXT_STEP);
        }
        let cleanup = match previous {
            Some(previous) if previous.identity_id != identity_id => Some(
                self.cleanup_replaced_hosted_grant(
                    extensions,
                    &previous,
                    credential_subject.is_user_api_key(),
                )
                .await,
            ),
            // Same-identity finalization revokes nothing. It only reports
            // the previous key that the saved grant no longer holds.
            Some(previous) if !credential_subject.is_user_api_key() => {
                Some(superseded_api_key_leftover(&previous))
            }
            _ => None,
        };
        if let Some(mut cleanup) = cleanup {
            if record.granted_vault_ids.is_empty()
                && let Some(step) = cleanup.get_mut("next_step")
            {
                *step = serde_json::json!(format!(
                    "{EMPTY_APPROVAL_NEXT_STEP} {REPLACEMENT_CLEANUP_NEXT_STEP}"
                ));
            }
            result
                .as_object_mut()
                .expect("grant response object")
                .extend(cleanup);
        }
        Ok(result)
    }

    async fn create_passwords_delegation_request(
        &self,
        extensions: &Extensions,
        create: HostedVaultAccessCreate<'_>,
    ) -> Result<CreatedHostedDelegation, McpError> {
        let client = self.api_client(extensions)?;
        let organization_id = hosted_passwords_destination_organization(&client).await?;
        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_hours(1))
            .map_err(|error| {
                McpError::internal_error(format!("hosted access expiry overflow: {error}"), None)
            })?;
        let body = hosted_vault_access_create_request(HostedVaultAccessCreateRequest {
            organization_id,
            request_id: create.request_id,
            user_id: create.user_id,
            display_name: create.display_name,
            kem_public: create.kem_public,
            signing_public: create.signing_public,
            expires_at,
            supersedes_request_id: create.supersedes_request_id,
        });
        let response = match client.delegation_create(&body).await {
            Ok(response) => response,
            Err(seren::Error::InvalidResponsePayload(bytes, e)) => {
                return crate::server::decode_publisher_gateway_body::<
                    seren::DataResponseDelegationPolicyRequestCreated,
                >(&bytes)
                .and_then(|response| created_hosted_delegation(response, &create))
                .map_err(|fallback| {
                    McpError::internal_error(
                        format!(
                            "Invalid response payload: {e}; gateway envelope parse failed: {fallback}"
                        ),
                        None,
                    )
                });
            }
            Err(e) => return Err(crate::server::seren_error_to_mcp_error(e).await),
        };
        created_hosted_delegation(response.into_inner(), &create)
            .map_err(|error| McpError::internal_error(error, None))
    }

    async fn get_passwords_delegation_request(
        &self,
        extensions: &Extensions,
        request_id: Uuid,
    ) -> Result<HostedDelegationSnapshot, McpError> {
        self.get_passwords_policy_request(extensions, request_id)
            .await
            .map(hosted_delegation_snapshot)
    }

    pub(crate) async fn get_passwords_policy_request(
        &self,
        extensions: &Extensions,
        request_id: Uuid,
    ) -> Result<seren::DelegationPolicyRequestView, McpError> {
        let client = self.api_client(extensions)?;
        let response = match client.delegation_get(&request_id).await {
            Ok(response) => response,
            Err(seren::Error::InvalidResponsePayload(bytes, e)) => {
                return crate::server::decode_publisher_gateway_body::<
                    seren::DataResponseDelegationPolicyRequest,
                >(&bytes)
                .map(|response| response.data)
                .map_err(|fallback| {
                    McpError::internal_error(
                        format!(
                            "Invalid response payload: {e}; gateway envelope parse failed: {fallback}"
                        ),
                        None,
                    )
                });
            }
            Err(e) => return Err(crate::server::seren_error_to_mcp_error(e).await),
        };
        Ok(response.into_inner().data)
    }

    async fn cleanup_replaced_hosted_grant(
        &self,
        extensions: &Extensions,
        previous: &HostedPasswordsAgent,
        user_api_key_subject: bool,
    ) -> serde_json::Map<String, serde_json::Value> {
        let mut result = serde_json::Map::new();
        result.insert(
            "replaced_identity_id".into(),
            serde_json::json!(previous.identity_id),
        );
        let client = self.api_client(extensions);
        let identity_client = self
            .validate_passwords_endpoint()
            .ok()
            .and_then(|_| self.bearer_token(extensions).ok())
            .and_then(|bearer| {
                self.passwords_api_client_for_bearer(&bearer, extensions)
                    .ok()
            });
        let identity_revoked = if let Some(client) = identity_client {
            match client.identity_revoke(&previous.identity_id).await {
                Ok(response) => serde_json::to_value(response.into_inner().data)
                    .is_ok_and(|data| passwords_identity_revoke_confirmed(&data)),
                Err(error) => {
                    passwords_error_status(&error) == Some(PasswordsStatus::Producer(404))
                }
            }
        } else {
            false
        };
        if !identity_revoked {
            result.insert(
                "leftover_identity_id".into(),
                serde_json::json!(previous.identity_id),
            );
        }
        if !user_api_key_subject {
            let name = format!("{} (seren-passwords hosted MCP)", previous.display_name);
            // Only a key ID captured from this grant's own creation response is
            // bound to the encrypted saved credential. A display name is not.
            if let (Some(id), Some(organization_id)) =
                (previous.api_key_id, previous.api_key_organization_id)
            {
                let revoked = if let Ok(client) = &client {
                    match client.revoke_org_api_key(&organization_id, &id).await {
                        Ok(_) => true,
                        // Key revocation is a Core route, so its direct 404 is authoritative.
                        Err(error) => {
                            passwords_error_status(&error) == Some(PasswordsStatus::Gateway(404))
                        }
                    }
                } else {
                    false
                };
                let field = if revoked {
                    "revoked_api_key_id"
                } else {
                    "leftover_api_key_id"
                };
                result.insert(field.into(), serde_json::json!(id));
                if !revoked {
                    result.insert(
                        "leftover_api_key_organization_id".into(),
                        serde_json::json!(organization_id),
                    );
                }
            } else {
                result.insert("leftover_api_key_name".into(), serde_json::json!(name));
                if let Some(id) = previous.api_key_id {
                    result.insert("leftover_api_key_id".into(), serde_json::json!(id));
                }
            }
        }
        if result.keys().any(|field| field.starts_with("leftover_")) {
            tracing::warn!(
                identity_id = %previous.identity_id,
                identity_cleanup_pending = result.contains_key("leftover_identity_id"),
                api_key_cleanup_pending = result.contains_key("leftover_api_key_id")
                    || result.contains_key("leftover_api_key_name"),
                "Hosted grant replaced with cleanup remaining"
            );
            result.insert(
                "next_step".into(),
                serde_json::json!(REPLACEMENT_CLEANUP_NEXT_STEP),
            );
        }
        result
    }

    async fn mint_hosted_passwords_agent_key(
        &self,
        extensions: &Extensions,
        identity_id: Uuid,
        display_name: &str,
    ) -> Result<(Zeroizing<String>, Uuid, Uuid), McpError> {
        let client = self.api_client(extensions)?;
        let response = match client
            .create_default_org_api_key(&seren::CreateApiKeyRequest {
                name: format!("{display_name} (seren-passwords hosted MCP)"),
                key_type: Some(seren::ApiKeyType::Agent),
                agent_identity_id: Some(identity_id),
                scopes: Some(vec!["publisher:seren-passwords".to_owned()]),
                expires_in_days: None,
            })
            .await
        {
            Ok(response) => response,
            Err(e) => return Err(crate::server::seren_error_to_mcp_error(e).await),
        };
        let key = response.into_inner().data;
        // The revoke route accepts the UUID `id`, not the opaque `key_id` string.
        Ok((Zeroizing::new(key.api_key), key.id, key.organization_id))
    }

    #[tool(
        description = "List Seren Passwords vaults available to this agent or session",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_vaults_list(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.passwords_vault_client(&extensions).await?;
        let vaults = client.list_vaults().await.map_err(vault_err)?;

        let output = vaults
            .into_iter()
            .map(|vault| {
                serde_json::json!({
                    "vault_id": vault.vault_id,
                    "name": vault.name,
                    "key_version": vault.key_version,
                })
            })
            .collect::<Vec<_>>();

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Create an encrypted Seren Passwords vault. Local MCP user mode only; call passwords_unlock first",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_create(
        &self,
        Parameters(params): Parameters<PasswordsVaultCreateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let name = params.name.trim();
        if name.is_empty() {
            return Err(McpError::invalid_params("name cannot be empty", None));
        }
        if !self.passwords_local_mode {
            let mut query = vec![("name", name.to_string())];
            if let Some(description) = params
                .description
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                query.push(("description", description.to_string()));
            }
            if let Some(mode) = params.requires_approval.as_ref() {
                query.push((
                    "requires_approval",
                    vault_approval_mode_param(mode).to_string(),
                ));
            }
            return hosted_passwords_ui_action_result(
                "create-vault",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_home_action_url("create-vault", &query)?,
            );
        }
        let (bearer, _, signing_private) = self.passwords_user_signing_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let identity = passwords_gateway_data(client.identity_get_me().await)
            .await?
            .data;
        let identity_public =
            decode_kem_public_key_field("kem_public_key", &identity.kem_public_key)?;
        let vault_id = Uuid::new_v4();
        let vault_key = generate_vault_key();
        let wrapped = wrap_vault_key_for_identity(&vault_key, &identity_public);
        let granted_signature = membership_grant_signature(
            &signing_private,
            vault_id,
            identity.identity_id,
            seren::AccessLevel::Admin,
            &wrapped,
        );
        let description_ciphertext = params
            .description
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|description| {
                BASE64.encode(encrypt_vault_description(
                    &vault_key,
                    vault_id.as_bytes(),
                    description,
                ))
            });
        let result = passwords_gateway_data(
            client
                .vault_create(&seren::CreateVaultRequest {
                    access_level: seren::AccessLevel::Admin,
                    description_ciphertext,
                    granted_signature,
                    initial_wrapped_vault_key: BASE64.encode(wrapped),
                    name_ciphertext: BASE64.encode(encrypt_vault_name(
                        &vault_key,
                        vault_id.as_bytes(),
                        name,
                    )),
                    owner_kind: seren::VaultOwnerKind::User,
                    requires_approval: params.requires_approval,
                    vault_id,
                })
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Soft-archive a Seren Passwords vault. Requires admin membership",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_archive(
        &self,
        Parameters(params): Parameters<PasswordsVaultArchiveParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(client.vault_archive(&params.vault_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Initiate Seren Passwords vault key rotation. Local MCP user mode only; call passwords_unlock first",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_rotation_initiate(
        &self,
        Parameters(params): Parameters<PasswordsVaultRotateInitiateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            return hosted_passwords_ui_action_result(
                "rotate-key",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_vault_action_url(params.vault_id, "rotate-key", &[])?,
            );
        }
        let (bearer, _, _) = self.passwords_user_signing_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(client.vault_rotation_initiate(&params.vault_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Complete Seren Passwords vault key rotation. Local MCP user mode only; call passwords_unlock first",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_rotation_complete(
        &self,
        Parameters(params): Parameters<PasswordsVaultRotateCompleteParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            return hosted_passwords_ui_action_result(
                "rotate-key",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_vault_action_url(params.vault_id, "rotate-key", &[])?,
            );
        }
        let (bearer, kem_private, signing_private) =
            self.passwords_user_signing_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let initiated_here = params.rotation_token.is_none();
        let rotation_token = match params.rotation_token {
            Some(token) => token,
            None => {
                passwords_gateway_data(client.vault_rotation_initiate(&params.vault_id).await)
                    .await?
                    .data
                    .rotation_token
            }
        };

        let body = match build_rotation_complete_request(
            &client,
            params.vault_id,
            rotation_token,
            &kem_private,
            &signing_private,
        )
        .await
        {
            Ok(body) => body,
            Err(error) => {
                if initiated_here {
                    let _ = client
                        .vault_rotation_cancel(
                            &params.vault_id,
                            &seren::RotationCancelRequest { rotation_token },
                        )
                        .await;
                }
                return Err(error);
            }
        };
        let result = passwords_gateway_data(
            client
                .vault_rotation_complete(&params.vault_id, &body)
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Cancel Seren Passwords vault key rotation. Requires admin membership",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_rotation_cancel(
        &self,
        Parameters(params): Parameters<PasswordsVaultRotateCancelParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(
            client
                .vault_rotation_cancel(
                    &params.vault_id,
                    &seren::RotationCancelRequest {
                        rotation_token: params.rotation_token,
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Export decrypted Seren Passwords items and attachments from one vault as plaintext JSON. Local MCP modes only",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_vault_export(
        &self,
        Parameters(params): Parameters<PasswordsVaultExportParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        if !self.passwords_local_mode {
            let client = self.passwords_vault_client(&extensions).await?;
            let vault = self
                .select_passwords_vault(&client, params.vault_id)
                .await?;
            let mut query = Vec::new();
            if params.exclude_attachments.unwrap_or(false) {
                query.push(("exclude_attachments", "true".to_string()));
            }
            return hosted_passwords_ui_action_result(
                "export-vault",
                HOSTED_PASSWORDS_BULK_PLAINTEXT_HANDOFF_REASON,
                hosted_passwords_vault_action_url(vault.vault_id, "export", &query)?,
            );
        }
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let api_client = self.api_client_for_bearer(&bearer, &extensions)?;
        let listed = client
            .list_items(vault.vault_id, &vault.key)
            .await
            .map_err(vault_err)?;
        let mut items = Vec::with_capacity(listed.len());
        let include_attachments = !params.exclude_attachments.unwrap_or(false);
        let mut attachment_plan = Vec::new();
        let mut attachment_count = 0usize;
        let mut attachments_omitted_count = 0usize;
        let mut attachments_omitted_bytes = 0usize;
        for item_id in listed.into_iter().map(|summary| summary.item_id) {
            let item = client
                .get_item(vault.vault_id, item_id, &vault.key)
                .await
                .map_err(vault_err)?;
            let metadata = serde_json::from_str::<serde_json::Value>(&item.metadata_json).ok();
            let sensitive = metadata_bool(metadata.as_ref(), "sensitive");
            let favorite = metadata_bool(metadata.as_ref(), "favorite");
            let item_index = items.len();
            items.push(serde_json::json!({
                "item_id": item.item_id,
                "title": item.title,
                "tags": item.tags,
                "sensitive": sensitive,
                "favorite": favorite,
                "content": item.content,
                "attachments": [],
            }));
            let attachments = passwords_gateway_data(
                api_client
                    .attachment_list(&vault.vault_id, &item.item_id)
                    .await,
            )
            .await?
            .data;
            let item_attachment_bytes = attachments
                .iter()
                .map(|attachment| usize::try_from(attachment.size_bytes.max(0)).unwrap_or(0))
                .sum::<usize>();
            if include_attachments {
                attachment_count += attachments.len();
                attachment_plan.push((item_index, item.item_id, attachments));
            } else {
                attachments_omitted_count += attachments.len();
                attachments_omitted_bytes += item_attachment_bytes;
            }
        }

        let mut exported_attachment_bytes = 0usize;
        for (item_index, item_id, attachments) in attachment_plan {
            let mut exported_attachments = Vec::with_capacity(attachments.len());
            for attachment in attachments {
                let attachment = passwords_gateway_data(
                    api_client
                        .attachment_get(&vault.vault_id, &item_id, &attachment.attachment_id)
                        .await,
                )
                .await?
                .data;
                let metadata =
                    decrypt_attachment_metadata_with_blob(&vault.key, item_id, &attachment)?;
                let plaintext = decrypt_attachment_blob(&vault.key, item_id, &attachment)?;
                exported_attachment_bytes += plaintext.len();
                exported_attachments.push(serde_json::json!({
                    "attachment_id": metadata.attachment_id,
                    "filename": metadata.filename,
                    "content_type": metadata.content_type,
                    "size_bytes": plaintext.len(),
                    "content_base64": BASE64.encode(&plaintext),
                }));
            }
            items[item_index]["attachments"] = serde_json::Value::Array(exported_attachments);
        }

        let output = serde_json::json!({
            "format": PASSWORDS_EXPORT_FORMAT,
            "version": PASSWORDS_EXPORT_VERSION,
            "vault": {
                "vault_id": vault.vault_id,
                "name": vault.name,
                "key_version": vault.key_version,
            },
            "attachments_included": include_attachments,
            "attachment_count": attachment_count,
            "attachment_bytes": exported_attachment_bytes,
            "attachments_omitted_count": attachments_omitted_count,
            "attachments_omitted_bytes": attachments_omitted_bytes,
            "items": items,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Import plaintext Seren Passwords items into a vault from passwords_vault_export JSON",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_import(
        &self,
        Parameters(params): Parameters<PasswordsVaultImportParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            let client = self.passwords_vault_client(&extensions).await?;
            let vault = self
                .select_passwords_vault(&client, params.vault_id)
                .await?;
            return hosted_passwords_ui_action_result(
                "import-vault",
                HOSTED_PASSWORDS_BULK_PLAINTEXT_HANDOFF_REASON,
                hosted_passwords_vault_action_url(vault.vault_id, "import", &[])?,
            );
        }
        validate_passwords_import_metadata(&params)?;
        if params.items.is_empty() {
            return Err(McpError::invalid_params("items cannot be empty", None));
        }
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let api_client = self.api_client_for_bearer(&bearer, &extensions)?;
        let mut imported = Vec::with_capacity(params.items.len());
        for item in params.items {
            let title = item.title.trim().to_string();
            if title.is_empty() {
                return Err(McpError::invalid_params(
                    "import item title cannot be empty",
                    None,
                ));
            }
            let attachments = item.attachments.unwrap_or_default();
            let sensitive = item.sensitive.unwrap_or(false);
            let favorite = item.favorite.unwrap_or(false);
            let (content_value, attachments) =
                prepare_passwords_import_item_content(item.content, attachments);
            let content = serde_json::from_value::<ItemContent>(content_value)
                .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
            let item_kind = item_content_kind(&content);
            let tags = item.tags.unwrap_or_default();
            let item_id = client
                .create_item(
                    vault.vault_id,
                    &vault.key,
                    content,
                    &title,
                    &tags,
                    sensitive,
                    vault.key_version,
                )
                .await
                .map_err(vault_err)?;
            let upload = async {
                if favorite {
                    restore_imported_item_favorite(
                        &api_client,
                        &vault,
                        item_id,
                        item_kind,
                        sensitive,
                    )
                    .await?;
                }
                let mut imported_attachment_count = 0usize;
                for attachment in attachments {
                    let filename = attachment.filename.trim();
                    if filename.is_empty() {
                        return Err(McpError::invalid_params(
                            "import attachment filename cannot be empty",
                            None,
                        ));
                    }
                    let content_type = attachment.content_type.as_deref().map(str::trim);
                    if content_type.is_some_and(str::is_empty) {
                        return Err(McpError::invalid_params(
                            "import attachment content_type cannot be empty",
                            None,
                        ));
                    }
                    let plaintext = Zeroizing::new(decode_passwords_b64_field(
                        "attachment.content_base64",
                        &attachment.content_base64,
                    )?);
                    if plaintext.len() != attachment.size_bytes {
                        return Err(McpError::invalid_params(
                            "import attachment size does not match content_base64",
                            None,
                        ));
                    }
                    upload_plaintext_attachment(
                        &api_client,
                        &vault,
                        item_id,
                        Some(attachment.attachment_id),
                        filename,
                        content_type,
                        &plaintext,
                    )
                    .await?;
                    imported_attachment_count += 1;
                }
                Ok::<usize, McpError>(imported_attachment_count)
            }
            .await;
            let imported_attachment_count = match upload {
                Ok(count) => count,
                Err(error) => {
                    cleanup_imported_item(&client, vault.vault_id, item_id).await;
                    return Err(error);
                }
            };
            imported.push(serde_json::json!({
                "item_id": item_id,
                "title": title,
                "attachment_count": imported_attachment_count,
            }));
        }
        let imported_attachment_count = imported
            .iter()
            .map(|item| {
                item.get("attachment_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize
            })
            .sum::<usize>();

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &serde_json::json!({
                "vault_id": vault.vault_id,
                "imported_count": imported.len(),
                "attachment_count": imported_attachment_count,
                "items": imported,
            }),
        )?]))
    }

    #[tool(
        description = "List Seren Passwords agent identities and vault grants owned by the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_agents_list(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let agents = passwords_gateway_data(client.agent_identity_list().await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &agents,
        )?]))
    }

    #[tool(
        description = "Revoke every active Seren Passwords agent identity owned by the current user",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_agents_freeze(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.api_client(&extensions)?;
        let hosted_user_id = if self.passwords_hosted_store.is_some() {
            Some(
                crate::server::extract_user_id_from_extensions(&extensions).ok_or_else(|| {
                    McpError::invalid_request(
                        "Missing authenticated user for hosted vault access",
                        None,
                    )
                })?,
            )
        } else {
            None
        };
        let active_agent_ids = passwords_gateway_data(client.agent_identity_list().await)
            .await?
            .data
            .into_iter()
            .filter(|agent| agent.identity.revoked_at.is_none())
            .map(|agent| agent.identity.identity_id)
            .collect::<Vec<_>>();
        let result = passwords_gateway_data(client.agent_identity_freeze().await)
            .await?
            .data;
        let mut hosted_credentials_removed = 0u64;
        if let (Some(store), Some(user_id)) = (&self.passwords_hosted_store, hosted_user_id) {
            for identity_id in active_agent_ids {
                hosted_credentials_removed += store
                    .delete_hosted_passwords_agent(user_id, identity_id)
                    .await
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            }
        }

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &serde_json::json!({
                "revoked": result.revoked,
                "hosted_credentials_removed": hosted_credentials_removed,
            }),
        )?]))
    }

    #[tool(
        description = "List Seren Passwords audit events visible to the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_audit_events_list(
        &self,
        Parameters(params): Parameters<PasswordsAuditEventsListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let from = parse_timestamp_param("from", params.from.as_deref())?;
        let to = parse_timestamp_param("to", params.to.as_deref())?;
        let client = self.api_client(&extensions)?;
        let events = passwords_gateway_data(
            client
                .audit_event_list(
                    params.action.as_deref(),
                    params.actor_identity_id.as_ref(),
                    from.as_ref(),
                    params.limit,
                    params.offset,
                    params.target_id.as_ref(),
                    params.target_kind.as_deref(),
                    to.as_ref(),
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &events,
        )?]))
    }

    #[tool(
        description = "Verify the Seren Passwords audit hash chain for the current organization database",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_audit_verify(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let result = passwords_gateway_data(client.audit_chain_verify().await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Update encrypted Seren Passwords vault display metadata. Requires admin membership",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_vault_update(
        &self,
        Parameters(params): Parameters<PasswordsVaultUpdateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if params.name.is_none() && params.description.is_none() {
            return Err(McpError::invalid_params(
                "At least one of name or description is required",
                None,
            ));
        }

        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = vault_client
            .list_vaults()
            .await
            .map_err(vault_err)?
            .into_iter()
            .find(|vault| vault.vault_id == params.vault_id)
            .ok_or_else(|| McpError::invalid_request("Vault is not available", None))?;

        let mut patch = seren::VaultPatchRequest {
            name_ciphertext: None,
            description_ciphertext: None,
        };
        if let Some(name) = params.name {
            let name = name.trim();
            if name.is_empty() {
                return Err(McpError::invalid_params("name cannot be empty", None));
            }
            patch.name_ciphertext = Some(BASE64.encode(encrypt_vault_name(
                &vault.key,
                vault.vault_id.as_bytes(),
                name,
            )));
        }
        if let Some(description) = params.description {
            patch.description_ciphertext = Some(BASE64.encode(encrypt_vault_description(
                &vault.key,
                vault.vault_id.as_bytes(),
                description.trim(),
            )));
        }

        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(client.vault_update(&vault.vault_id, &patch).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Request Seren Passwords approval for a vault or item target",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_approval_request(
        &self,
        Parameters(params): Parameters<PasswordsApprovalRequestParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.api_client(&extensions)?;
        let approval = passwords_gateway_data(
            client
                .approval_create(&seren::CreateApprovalRequest {
                    replaced_item_ids: Vec::new(),
                    target_id: Some(params.target_id),
                    target_kind: params.target_kind.into(),
                    timeout_seconds: params.timeout_seconds,
                })
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &approval,
        )?]))
    }

    #[tool(
        description = "List pending vault and item approvals visible to the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_approvals_list(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let approvals = passwords_gateway_data(client.approval_list_pending(None).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &approvals,
        )?]))
    }

    #[tool(
        description = "Get one Seren Passwords approval request",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_approval_get(
        &self,
        Parameters(params): Parameters<PasswordsApprovalIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let approval = passwords_gateway_data(client.approval_get(&params.approval_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &approval,
        )?]))
    }

    #[tool(
        description = "Approve a pending vault or item request. Choose what to share for copy requests in Seren Passwords.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_approval_approve(
        &self,
        Parameters(params): Parameters<PasswordsApprovalIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let (bearer, kem_private) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let context = client
            .password_key_approval_context(params.approval_id)
            .await
            .map_err(|error| McpError::invalid_request(error.to_string(), None))?;
        let one_shot_wrapped_key = build_approval_wrapped_key(&kem_private, &context)?;
        let approval = passwords_gateway_data(
            client
                .approval_approve(
                    &params.approval_id,
                    &seren::ApprovalDecisionRequest {
                        copy: None,
                        one_shot_wrapped_key: BASE64.encode(one_shot_wrapped_key),
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &approval,
        )?]))
    }

    #[tool(
        description = "Deny a pending Seren Passwords approval request",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_approval_deny(
        &self,
        Parameters(params): Parameters<PasswordsApprovalIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.api_client(&extensions)?;
        let approval = passwords_gateway_data(client.approval_deny(&params.approval_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &approval,
        )?]))
    }

    #[tool(
        description = "List active Seren Passwords memberships for a vault",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_memberships_list(
        &self,
        Parameters(params): Parameters<PasswordsMembershipsListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let memberships = passwords_gateway_data(client.membership_list(&params.vault_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &memberships,
        )?]))
    }

    #[tool(
        description = "Grant Seren Passwords vault membership. Local mode performs the grant; hosted mode returns a browser handoff for a non-member user or agent identity",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_membership_grant(
        &self,
        Parameters(params): Parameters<PasswordsMembershipGrantParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            let client = self.api_client(&extensions)?;
            let (identity_result, memberships_result) = tokio::join!(
                client.identity_get(&params.identity_id),
                client.membership_list(&params.vault_id),
            );
            let identity = passwords_gateway_data(identity_result).await?.data;
            let memberships = passwords_gateway_data(memberships_result).await?.data;
            let already_member = memberships
                .iter()
                .any(|membership| membership.identity_id == params.identity_id);
            if let Some(reason) =
                hosted_membership_handoff_unavailable(&identity.kind, already_member)
            {
                return Err(McpError::invalid_request(reason, None));
            }
            let query = [
                ("identity_id", params.identity_id.to_string()),
                (
                    "access_level",
                    passwords_access_level_param(&params.access_level).to_string(),
                ),
            ];
            return hosted_passwords_ui_action_result(
                "grant-membership",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_vault_action_url(params.vault_id, "grant-membership", &query)?,
            );
        }
        let (bearer, _, signing_private) = self.passwords_user_signing_auth(&extensions).await?;
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, Some(params.vault_id))
            .await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let identity = passwords_gateway_data(client.identity_get(&params.identity_id).await)
            .await?
            .data;
        let recipient_public =
            decode_kem_public_key_field("kem_public_key", &identity.kem_public_key)?;
        let access_level = seren::AccessLevel::from(params.access_level);
        let wrapped = wrap_vault_key_for_identity(&vault.key, &recipient_public);
        let granted_signature = membership_grant_signature(
            &signing_private,
            vault.vault_id,
            params.identity_id,
            access_level,
            &wrapped,
        );
        let result = passwords_gateway_data(
            client
                .membership_grant(
                    &vault.vault_id,
                    &seren::MembershipGrantRequest {
                        access_level,
                        granted_signature,
                        identity_id: params.identity_id,
                        wrapped_vault_key: BASE64.encode(wrapped),
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Revoke an identity's Seren Passwords vault membership. Requires admin membership",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_membership_revoke(
        &self,
        Parameters(params): Parameters<PasswordsMembershipRevokeParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(
            client
                .membership_revoke(&params.vault_id, &params.identity_id)
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Change an active Seren Passwords vault membership's access level atomically. Local mode performs the update; hosted mode returns a targeted browser handoff",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_membership_update_access(
        &self,
        Parameters(params): Parameters<PasswordsMembershipUpdateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            let client = self.api_client(&extensions)?;
            let (identity_result, memberships_result) = tokio::join!(
                client.identity_get(&params.identity_id),
                client.membership_list(&params.vault_id),
            );
            let identity = passwords_gateway_data(identity_result).await?.data;
            let memberships = passwords_gateway_data(memberships_result).await?.data;
            let current_access = memberships
                .iter()
                .find(|membership| membership.identity_id == params.identity_id)
                .map(|membership| membership.access_level);
            let requested_access = seren::AccessLevel::from(params.access_level);
            if let Some(reason) = hosted_membership_update_handoff_unavailable(
                &identity.kind,
                current_access,
                requested_access,
            ) {
                return Err(McpError::invalid_request(reason, None));
            }
            let query = [
                ("identity_id", params.identity_id.to_string()),
                (
                    "access_level",
                    passwords_access_level_param(&params.access_level).to_string(),
                ),
            ];
            return hosted_passwords_ui_action_result(
                "change-membership-access",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_vault_action_url(
                    params.vault_id,
                    "change-membership-access",
                    &query,
                )?,
            );
        }

        let (bearer, _, signing_private) = self.passwords_user_signing_auth(&extensions).await?;
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, Some(params.vault_id))
            .await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let identity = passwords_gateway_data(client.identity_get(&params.identity_id).await)
            .await?
            .data;
        let recipient_public =
            decode_kem_public_key_field("kem_public_key", &identity.kem_public_key)?;
        let access_level = seren::AccessLevel::from(params.access_level);
        let wrapped = wrap_vault_key_for_identity(&vault.key, &recipient_public);
        let granted_signature = membership_grant_signature(
            &signing_private,
            vault.vault_id,
            params.identity_id,
            access_level,
            &wrapped,
        );
        let result = passwords_gateway_data(
            client
                .membership_update_access(
                    &vault.vault_id,
                    &params.identity_id,
                    &seren::MembershipGrantRequest {
                        access_level,
                        granted_signature,
                        identity_id: params.identity_id,
                        wrapped_vault_key: BASE64.encode(wrapped),
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Create a Seren Passwords vault invitation token. Requires admin membership",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_invitation_create(
        &self,
        Parameters(params): Parameters<PasswordsInvitationCreateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let email = params.email.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Err(McpError::invalid_params(
                "email must be a valid email address",
                None,
            ));
        }
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, Some(params.vault_id))
            .await?;
        let invitation_id = Uuid::new_v4();
        let email_ciphertext = encrypt_vault_invitation_email(
            &vault.key,
            vault.vault_id.as_bytes(),
            invitation_id.as_bytes(),
            &email,
        );
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let invitation = passwords_gateway_data(
            client
                .invitation_create(
                    &vault.vault_id,
                    &seren::CreateInvitationRequest {
                        access_level: params.access_level.into(),
                        expires_in_hours: params.expires_in_hours,
                        invitation_id,
                        invitee_email: email.clone(),
                        invitee_email_ciphertext: BASE64.encode(email_ciphertext),
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &invitation,
        )?]))
    }

    #[tool(
        description = "List Seren Passwords invitations. Pass vault_id for vault invitations; omit for pending redeemed invitations",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_invitations_list(
        &self,
        Parameters(params): Parameters<PasswordsInvitationsListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let invitations = if let Some(vault_id) = params.vault_id {
            let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
            let client = self.api_client_for_bearer(&bearer, &extensions)?;
            passwords_gateway_data(client.invitation_list_for_vault(&vault_id).await)
                .await?
                .data
        } else {
            let client = self.api_client(&extensions)?;
            passwords_gateway_data(client.invitation_list_pending().await)
                .await?
                .data
        };

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &invitations,
        )?]))
    }

    #[tool(
        description = "Redeem a Seren Passwords invitation token as the current identity",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_invitation_redeem(
        &self,
        Parameters(params): Parameters<PasswordsInvitationRedeemParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let token = params.token.trim().to_string();
        if token.is_empty() {
            return Err(McpError::invalid_params(
                "invitation token is required",
                None,
            ));
        }
        let recipient_email = params
            .email
            .map(|email| email.trim().to_ascii_lowercase())
            .filter(|email| !email.is_empty());
        if recipient_email
            .as_deref()
            .is_some_and(|email| !email.contains('@'))
        {
            return Err(McpError::invalid_params(
                "email must be a valid email address",
                None,
            ));
        }
        let client = self.api_client(&extensions)?;
        let invitation = passwords_gateway_data(
            client
                .invitation_redeem(&seren::RedeemRequest {
                    invitation_token: token,
                    recipient_email,
                })
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &invitation,
        )?]))
    }

    #[tool(
        description = "Complete a redeemed Seren Passwords invitation. Local MCP user mode only; call passwords_unlock first",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_invitation_complete(
        &self,
        Parameters(params): Parameters<PasswordsInvitationCompleteParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        if !self.passwords_local_mode {
            let query = [("invitation_id", params.invitation_id.to_string())];
            return hosted_passwords_ui_action_result(
                "complete-invitation",
                HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON,
                hosted_passwords_vault_action_url(params.vault_id, "complete-invitation", &query)?,
            );
        }
        let (bearer, _, signing_private) = self.passwords_user_signing_auth(&extensions).await?;
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, Some(params.vault_id))
            .await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let invitations =
            passwords_gateway_data(client.invitation_list_for_vault(&vault.vault_id).await)
                .await?
                .data;
        let invitation = invitations
            .into_iter()
            .find(|invitation| invitation.invitation_id == params.invitation_id)
            .ok_or_else(|| McpError::invalid_request("Invitation is not available", None))?;
        let identity_id = invitation
            .redeemed_by_identity
            .ok_or_else(|| McpError::invalid_request("Invitation has not been redeemed", None))?;
        let identity = passwords_gateway_data(client.identity_get(&identity_id).await)
            .await?
            .data;
        let recipient_public =
            decode_kem_public_key_field("kem_public_key", &identity.kem_public_key)?;
        let wrapped = wrap_vault_key_for_identity(&vault.key, &recipient_public);
        let granted_signature = membership_grant_signature(
            &signing_private,
            vault.vault_id,
            identity_id,
            invitation.access_level,
            &wrapped,
        );
        let result = passwords_gateway_data(
            client
                .membership_grant(
                    &vault.vault_id,
                    &seren::MembershipGrantRequest {
                        access_level: invitation.access_level,
                        granted_signature,
                        identity_id,
                        wrapped_vault_key: BASE64.encode(wrapped),
                    },
                )
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "List outbound Seren Passwords live shares visible to the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_shares_outbound_list(
        &self,
        Parameters(params): Parameters<PasswordsSharesOutboundListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let shares =
            passwords_gateway_data(client.share_list_outbound(params.vault_id.as_ref()).await)
                .await?
                .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &shares,
        )?]))
    }

    #[tool(
        description = "List received Seren Passwords live shares visible to the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_shares_received_list(
        &self,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let shares = passwords_gateway_data(client.share_list_received().await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &shares,
        )?]))
    }

    #[tool(
        description = "Get one Seren Passwords live share record visible to the current user",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_share_get(
        &self,
        Parameters(params): Parameters<PasswordsShareIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.api_client(&extensions)?;
        let share = passwords_gateway_data(client.share_get(&params.share_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &share,
        )?]))
    }

    #[tool(
        description = "Revoke a Seren Passwords live share visible to the current user",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_share_revoke(
        &self,
        Parameters(params): Parameters<PasswordsShareIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.api_client(&extensions)?;
        let share = passwords_gateway_data(client.share_revoke(&params.share_id).await)
            .await?
            .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &share,
        )?]))
    }

    #[tool(
        description = "List items (id and title only) in a Seren Passwords vault",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_items_list(
        &self,
        Parameters(params): Parameters<PasswordsItemsListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let items = client
            .list_items(vault.vault_id, &vault.key)
            .await
            .map_err(vault_err)?;

        let output = items
            .into_iter()
            .map(|summary| {
                serde_json::json!({
                    "item_id": summary.item_id,
                    "title": summary.title,
                })
            })
            .collect::<Vec<_>>();

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Get a Seren Passwords item. Decrypted content is redacted unless reveal=true",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_item_get(
        &self,
        Parameters(params): Parameters<PasswordsItemGetParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let reveal = params.reveal.unwrap_or(false);
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let item = client
            .get_item(vault.vault_id, params.item_id, &vault.key)
            .await
            .map_err(vault_err)?;

        let item_kind = serde_json::from_str::<serde_json::Value>(&item.metadata_json)
            .ok()
            .and_then(|value| {
                value
                    .get("item_kind")
                    .and_then(|kind| kind.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "unknown".to_string());

        let mut output = serde_json::json!({
            "item_id": item.item_id,
            "title": item.title,
            "tags": item.tags,
            "item_kind": item_kind,
            "revealed": reveal,
        });

        if reveal {
            let content = serde_json::to_value(&item.content)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            output["content"] = content;
        }

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Create a Seren Passwords item (login, api_credential, or secure_note)",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_create(
        &self,
        Parameters(params): Parameters<PasswordsItemCreateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;

        let sensitive = params.sensitive.unwrap_or(false);
        let tags = params.tags.unwrap_or_default();

        let (content, reference_field) = match params.kind.as_str() {
            "login" => {
                if params.body.is_some() {
                    return Err(McpError::invalid_request(
                        "body is only valid for secure_note items",
                        None,
                    ));
                }
                if params.key.is_some() || params.credential_kind.is_some() {
                    return Err(McpError::invalid_request(
                        "key and credential_kind are only valid for api_credential items",
                        None,
                    ));
                }
                let password = params.password.ok_or_else(|| {
                    McpError::invalid_request("login items require a password", None)
                })?;
                let (notes, notes_text) =
                    prose::from_plaintext(params.notes.as_deref().unwrap_or_default());
                let content = ItemContent::Login(LoginContent {
                    username: params.username.unwrap_or_default(),
                    password,
                    urls: params
                        .urls
                        .unwrap_or_default()
                        .into_iter()
                        .map(LoginUrl::from)
                        .collect(),
                    notes,
                    notes_text,
                    ..LoginContent::default()
                });
                (content, "password")
            }
            "api_credential" => {
                if params.body.is_some() {
                    return Err(McpError::invalid_request(
                        "body is only valid for secure_note items",
                        None,
                    ));
                }
                if params.username.is_some() || params.urls.is_some() || params.password.is_some() {
                    return Err(McpError::invalid_request(
                        "username, password, and urls are only valid for login items",
                        None,
                    ));
                }
                let key = params.key.ok_or_else(|| {
                    McpError::invalid_request("api_credential items require a key", None)
                })?;
                let (notes, notes_text) =
                    prose::from_plaintext(params.notes.as_deref().unwrap_or_default());
                let content = ItemContent::ApiCredential(ApiCredentialContent {
                    kind: api_credential_kind(
                        params.credential_kind.as_deref().unwrap_or("api_key"),
                    )?,
                    primary_value: key,
                    notes,
                    notes_text,
                    ..ApiCredentialContent::default()
                });
                (content, "primary_value")
            }
            "secure_note" => {
                if params.username.is_some()
                    || params.password.is_some()
                    || params.urls.is_some()
                    || params.key.is_some()
                    || params.credential_kind.is_some()
                    || params.notes.is_some()
                {
                    return Err(McpError::invalid_request(
                        "only body is valid for secure_note items",
                        None,
                    ));
                }
                let body = params.body.ok_or_else(|| {
                    McpError::invalid_request("secure_note items require a body", None)
                })?;
                let (body, body_text) = prose::from_plaintext(&body);
                let content = ItemContent::SecureNote(SecureNoteContent {
                    body,
                    body_text,
                    ..SecureNoteContent::default()
                });
                (content, "body")
            }
            other => {
                return Err(McpError::invalid_request(
                    format!("unknown item kind: {other}"),
                    None,
                ));
            }
        };

        let item_id = client
            .create_item(
                vault.vault_id,
                &vault.key,
                content,
                &params.title,
                &tags,
                sensitive,
                vault.key_version,
            )
            .await
            .map_err(vault_err)?;

        let output = serde_json::json!({
            "vault_id": vault.vault_id,
            "item_id": item_id,
            "item_kind": params.kind,
            "reference": format!(
                "seren-secrets://{}/{}/{}",
                vault.vault_id, item_id, reference_field
            ),
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Update a Seren Passwords item. Only provided fields change; the rest are preserved",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_update(
        &self,
        Parameters(params): Parameters<PasswordsItemUpdateParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let item = client
            .get_item(vault.vault_id, params.item_id, &vault.key)
            .await
            .map_err(vault_err)?;

        let title = params.title.unwrap_or(item.title);
        let tags = params.tags.unwrap_or(item.tags);
        let sensitive = match params.sensitive {
            Some(value) => value,
            None => serde_json::from_str::<serde_json::Value>(&item.metadata_json)
                .ok()
                .and_then(|value| value.get("sensitive").and_then(serde_json::Value::as_bool))
                .unwrap_or(false),
        };

        let mut content = item.content;
        match &mut content {
            ItemContent::Login(login) => {
                if let Some(username) = params.username {
                    login.username = username;
                }
                if let Some(password) = params.password {
                    login.password = password;
                }
                if let Some(urls) = params.urls {
                    login.urls = urls.into_iter().map(LoginUrl::from).collect();
                }
                if let Some(notes) = params.notes {
                    let (doc, text) = prose::from_plaintext(&notes);
                    login.notes = doc;
                    login.notes_text = text;
                }
                if params.key.is_some() || params.credential_kind.is_some() {
                    return Err(McpError::invalid_request(
                        "key and credential_kind are only valid for api_credential items",
                        None,
                    ));
                }
                if params.body.is_some() {
                    return Err(McpError::invalid_request(
                        "body is only valid for secure_note items",
                        None,
                    ));
                }
            }
            ItemContent::ApiCredential(cred) => {
                if let Some(key) = params.key {
                    cred.primary_value = key;
                }
                if let Some(kind) = params.credential_kind {
                    cred.kind = api_credential_kind(&kind)?;
                }
                if let Some(notes) = params.notes {
                    let (doc, text) = prose::from_plaintext(&notes);
                    cred.notes = doc;
                    cred.notes_text = text;
                }
                if params.password.is_some() || params.username.is_some() || params.urls.is_some() {
                    return Err(McpError::invalid_request(
                        "username, password, and urls are only valid for login items",
                        None,
                    ));
                }
                if params.body.is_some() {
                    return Err(McpError::invalid_request(
                        "body is only valid for secure_note items",
                        None,
                    ));
                }
            }
            ItemContent::SecureNote(note) => {
                if let Some(body) = params.body {
                    let (doc, text) = prose::from_plaintext(&body);
                    note.body = doc;
                    note.body_text = text;
                }
                if params.password.is_some() || params.username.is_some() || params.urls.is_some() {
                    return Err(McpError::invalid_request(
                        "username, password, and urls are only valid for login items",
                        None,
                    ));
                }
                if params.key.is_some() || params.credential_kind.is_some() {
                    return Err(McpError::invalid_request(
                        "key and credential_kind are only valid for api_credential items",
                        None,
                    ));
                }
                if params.notes.is_some() {
                    return Err(McpError::invalid_request(
                        "notes is only valid for login and api_credential items; use body for secure notes",
                        None,
                    ));
                }
            }
            _ => {
                if params.password.is_some()
                    || params.key.is_some()
                    || params.body.is_some()
                    || params.username.is_some()
                    || params.urls.is_some()
                    || params.credential_kind.is_some()
                    || params.notes.is_some()
                {
                    return Err(McpError::invalid_request(
                        "updating this item kind is not supported",
                        None,
                    ));
                }
            }
        }

        client
            .update_item(
                vault.vault_id,
                params.item_id,
                &vault.key,
                content,
                &title,
                &tags,
                None,
                sensitive,
                vault.key_version,
                None,
            )
            .await
            .map_err(vault_err)?;

        let output = serde_json::json!({
            "vault_id": vault.vault_id,
            "item_id": params.item_id,
            "updated": true,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Delete (trash) a Seren Passwords item",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_delete(
        &self,
        Parameters(params): Parameters<PasswordsItemDeleteParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        client
            .delete_item(vault.vault_id, params.item_id)
            .await
            .map_err(vault_err)?;

        let output = serde_json::json!({
            "vault_id": vault.vault_id,
            "item_id": params.item_id,
            "deleted": true,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Restore a previously deleted Seren Passwords item",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_restore(
        &self,
        Parameters(params): Parameters<PasswordsItemRestoreParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        client
            .restore_item(vault.vault_id, params.item_id)
            .await
            .map_err(vault_err)?;

        let output = serde_json::json!({
            "vault_id": vault.vault_id,
            "item_id": params.item_id,
            "restored": true,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Duplicate a Seren Passwords item into another vault",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_duplicate(
        &self,
        Parameters(params): Parameters<PasswordsItemCopyParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let api_client = self.passwords_api_client(&extensions).await?;
        let source = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let target = self
            .select_passwords_vault(&client, Some(params.target_vault_id))
            .await?;
        ensure_distinct_transfer_vaults(source.vault_id, target.vault_id)?;
        let new_item_id =
            duplicate_item_via_api(&api_client, &client, &source, params.item_id, &target).await?;

        let output = serde_json::json!({
            "source_vault_id": source.vault_id,
            "source_item_id": params.item_id,
            "target_vault_id": target.vault_id,
            "item_id": new_item_id,
            "copied": true,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Move a Seren Passwords item into another vault",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_item_move(
        &self,
        Parameters(params): Parameters<PasswordsItemMoveParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let client = self.passwords_vault_client(&extensions).await?;
        let api_client = self.passwords_api_client(&extensions).await?;
        let source = self
            .select_passwords_vault(&client, params.vault_id)
            .await?;
        let target = self
            .select_passwords_vault(&client, Some(params.target_vault_id))
            .await?;
        ensure_distinct_transfer_vaults(source.vault_id, target.vault_id)?;
        let moved_item_id =
            move_item_via_api(&api_client, &client, &source, params.item_id, &target).await?;

        let output = serde_json::json!({
            "source_vault_id": source.vault_id,
            "source_item_id": params.item_id,
            "target_vault_id": target.vault_id,
            "item_id": moved_item_id,
            "moved": true,
        });

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "List decrypted attachment metadata for a Seren Passwords item",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_attachments_list(
        &self,
        Parameters(params): Parameters<PasswordsAttachmentListParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let attachments = passwords_gateway_data(
            client
                .attachment_list(&vault.vault_id, &params.item_id)
                .await,
        )
        .await?
        .data
        .into_iter()
        .map(|attachment| decrypt_attachment_metadata(&vault.key, params.item_id, &attachment))
        .collect::<Result<Vec<_>, _>>()?;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &attachments,
        )?]))
    }

    #[tool(
        description = "Encrypt and upload one attachment to a Seren Passwords item",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_attachment_upload(
        &self,
        Parameters(params): Parameters<PasswordsAttachmentUploadParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let plaintext = Zeroizing::new(decode_passwords_b64_field(
            "content_base64",
            &params.content_base64,
        )?);
        let filename = params.filename.trim();
        if filename.is_empty() {
            return Err(McpError::invalid_request(
                "Attachment filename cannot be empty",
                None,
            ));
        }
        let content_type = params.content_type.as_deref().map(str::trim);

        let metadata = upload_plaintext_attachment(
            &client,
            &vault,
            params.item_id,
            None,
            filename,
            content_type,
            &plaintext,
        )
        .await?;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &metadata,
        )?]))
    }

    #[tool(
        description = "Download and decrypt one Seren Passwords attachment as base64 content",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_attachment_download(
        &self,
        Parameters(params): Parameters<PasswordsAttachmentIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let attachment = passwords_gateway_data(
            client
                .attachment_get(&vault.vault_id, &params.item_id, &params.attachment_id)
                .await,
        )
        .await?
        .data;
        let metadata =
            decrypt_attachment_metadata_with_blob(&vault.key, params.item_id, &attachment)?;
        let plaintext = decrypt_attachment_blob(&vault.key, params.item_id, &attachment)?;
        let output = DecryptedAttachmentOutput {
            attachment: metadata,
            content_base64: BASE64.encode(&plaintext),
            content_bytes: plaintext.len(),
        };

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &output,
        )?]))
    }

    #[tool(
        description = "Delete one Seren Passwords attachment from an item",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_attachment_delete(
        &self,
        Parameters(params): Parameters<PasswordsAttachmentIdParams>,
        extensions: Extensions,
    ) -> Result<CallToolResult, McpError> {
        crate::server::ensure_writes_allowed(&extensions)?;
        let vault_client = self.passwords_vault_client(&extensions).await?;
        let vault = self
            .select_passwords_vault(&vault_client, params.vault_id)
            .await?;
        let (bearer, _) = self.passwords_vault_auth(&extensions).await?;
        let client = self.api_client_for_bearer(&bearer, &extensions)?;
        let result = passwords_gateway_data(
            client
                .attachment_delete(&vault.vault_id, &params.item_id, &params.attachment_id)
                .await,
        )
        .await?
        .data;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &result,
        )?]))
    }

    #[tool(
        description = "Unlock the Seren Passwords vault in user mode using the account master password. \
The master password is read from a secure source (SEREN_PASSWORDS_MASTER_PASSWORD env var or an \
attached terminal), never from tool arguments. Local MCP modes only.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_unlock(&self, extensions: Extensions) -> Result<CallToolResult, McpError> {
        // The master password is sourced outside tool arguments and only the
        // derived key source is retained.
        self.passwords_unlock_session(&extensions).await?;
        Ok(CallToolResult::success(vec![crate::server::json_content(
            &serde_json::json!({ "unlocked": true }),
        )?]))
    }

    #[tool(
        description = "Lock the Seren Passwords vault, discarding any user-mode session and its derived key material",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn passwords_lock(&self, _extensions: Extensions) -> Result<CallToolResult, McpError> {
        self.passwords_lock_session().await;
        Ok(CallToolResult::success(vec![crate::server::json_content(
            &serde_json::json!({ "locked": true }),
        )?]))
    }

    #[tool(
        description = "Generate a strong password or passphrase (local, never stored)",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn passwords_generate_password(
        &self,
        Parameters(params): Parameters<PasswordsGeneratePasswordParams>,
    ) -> Result<CallToolResult, McpError> {
        let mode = params.mode.as_deref().unwrap_or("random");
        let recipe = match mode {
            "random" => PasswordRecipe::Random {
                length: params.length.unwrap_or(20),
                upper: params.upper.unwrap_or(true),
                lower: params.lower.unwrap_or(true),
                digits: params.digits.unwrap_or(true),
                symbols: params.symbols.unwrap_or(true),
            },
            "passphrase" => PasswordRecipe::Passphrase {
                word_count: params.word_count.unwrap_or(5),
                separator: params.separator.unwrap_or('-'),
                capitalize_first: params.capitalize_first.unwrap_or(true),
            },
            "hex" => PasswordRecipe::Hex {
                length: params.length.unwrap_or(32),
            },
            other => {
                return Err(McpError::invalid_request(
                    format!("unknown mode: {other}"),
                    None,
                ));
            }
        };

        let generated = seren_secrets_crypto::password_generator::generate(&recipe)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(CallToolResult::success(vec![crate::server::json_content(
            &serde_json::json!({ "password": generated }),
        )?]))
    }
}

async fn duplicate_item_via_api(
    api_client: &seren::Client,
    vault_client: &seren_secrets_resolver::VaultClient,
    source: &seren_secrets_resolver::vault::DecryptedVault,
    item_id: Uuid,
    target: &seren_secrets_resolver::vault::DecryptedVault,
) -> Result<Uuid, McpError> {
    let item = vault_client
        .get_item(source.vault_id, item_id, &source.key)
        .await
        .map_err(vault_err)?;
    let record = fetch_password_item_record(api_client, source.vault_id, item_id).await?;
    ensure_item_record_matches(&record, source.vault_id, item_id)?;
    let content_key = unwrap_item_content_key(
        &source.key,
        item_id.as_bytes(),
        &decode_passwords_b64_field("content_key_wrap", &record.content_key_wrap)?,
    )
    .map_err(|_| McpError::invalid_request("Could not unwrap item content key", None))?;
    let new_item_id = Uuid::new_v4();
    let (attachments, attachment_id_map) =
        duplicate_item_attachments(api_client, source, item_id, target, new_item_id).await?;

    let mut content = item.content;
    if !attachment_id_map.is_empty() {
        let content_value = serde_json::to_value(&content)
            .map_err(|_| McpError::internal_error("Could not serialize item content", None))?;
        let rewritten = rewrite_attachment_references(content_value, &attachment_id_map);
        content = serde_json::from_value(rewritten).map_err(|_| {
            McpError::internal_error("Could not rewrite attachment references", None)
        })?;
    }

    let request = seren::DuplicateItemRequest {
        attachments,
        content_ciphertext: BASE64.encode(
            encrypt_item_with_content_key(&content_key, new_item_id.as_bytes(), &content)
                .map_err(|_| McpError::invalid_request("Could not encrypt item content", None))?,
        ),
        content_key_wrap: BASE64.encode(wrap_item_content_key(
            &target.key,
            new_item_id.as_bytes(),
            &content_key,
        )),
        item_id: new_item_id,
        metadata_ciphertext: BASE64.encode(encrypt_metadata_json(
            &target.key,
            new_item_id.as_bytes(),
            &item.metadata_json,
        )),
        tags_ciphertext: encrypt_tags_for_transfer(&target.key, new_item_id, &item.tags)?,
        target_vault_id: Some(target.vault_id),
        title_blind_index: String::new(),
        title_ciphertext: BASE64.encode(encrypt_title(
            &target.key,
            new_item_id.as_bytes(),
            &item.title,
        )),
        wrapping_key_version: Some(target.key_version),
    };

    let created = passwords_gateway_data(
        api_client
            .item_duplicate(&source.vault_id, &item_id, &request)
            .await,
    )
    .await?
    .data;
    if created.item_id != new_item_id || created.vault_id != target.vault_id {
        return Err(McpError::internal_error(
            "Password item duplicate response did not match requested destination",
            None,
        ));
    }
    Ok(created.item_id)
}

async fn move_item_via_api(
    api_client: &seren::Client,
    vault_client: &seren_secrets_resolver::VaultClient,
    source: &seren_secrets_resolver::vault::DecryptedVault,
    item_id: Uuid,
    target: &seren_secrets_resolver::vault::DecryptedVault,
) -> Result<Uuid, McpError> {
    let item = vault_client
        .get_item(source.vault_id, item_id, &source.key)
        .await
        .map_err(vault_err)?;
    let record = fetch_password_item_record(api_client, source.vault_id, item_id).await?;
    ensure_item_record_matches(&record, source.vault_id, item_id)?;
    let content_key = unwrap_item_content_key(
        &source.key,
        item_id.as_bytes(),
        &decode_passwords_b64_field("content_key_wrap", &record.content_key_wrap)?,
    )
    .map_err(|_| McpError::invalid_request("Could not unwrap item content key", None))?;
    let attachments = move_item_attachments(api_client, source, item_id, target).await?;

    let request = seren::MoveItemRequest {
        attachments,
        content_key_wrap: BASE64.encode(wrap_item_content_key(
            &target.key,
            item_id.as_bytes(),
            &content_key,
        )),
        metadata_ciphertext: BASE64.encode(encrypt_metadata_json(
            &target.key,
            item_id.as_bytes(),
            &item.metadata_json,
        )),
        tags_ciphertext: encrypt_tags_for_transfer(&target.key, item_id, &item.tags)?,
        target_vault_id: target.vault_id,
        title_blind_index: String::new(),
        title_ciphertext: BASE64.encode(encrypt_title(
            &target.key,
            item_id.as_bytes(),
            &item.title,
        )),
        wrapping_key_version: Some(target.key_version),
    };

    let moved = passwords_gateway_data(
        api_client
            .item_move(&source.vault_id, &item_id, &request)
            .await,
    )
    .await?
    .data;
    if moved.item_id != item_id || moved.vault_id != target.vault_id {
        return Err(McpError::internal_error(
            "Password item move response did not match requested destination",
            None,
        ));
    }
    Ok(moved.item_id)
}

async fn fetch_password_item_record(
    api_client: &seren::Client,
    vault_id: Uuid,
    item_id: Uuid,
) -> Result<seren::ItemRecord, McpError> {
    Ok(
        passwords_gateway_data(api_client.item_get(&vault_id, &item_id).await)
            .await?
            .data,
    )
}

fn ensure_item_record_matches(
    record: &seren::ItemRecord,
    expected_vault_id: Uuid,
    expected_item_id: Uuid,
) -> Result<(), McpError> {
    if record.vault_id != expected_vault_id || record.item_id != expected_item_id {
        return Err(McpError::internal_error(
            "Password item response did not match requested item",
            None,
        ));
    }
    Ok(())
}

async fn duplicate_item_attachments(
    api_client: &seren::Client,
    source: &seren_secrets_resolver::vault::DecryptedVault,
    source_item_id: Uuid,
    target: &seren_secrets_resolver::vault::DecryptedVault,
    target_item_id: Uuid,
) -> Result<
    (
        Vec<seren::DuplicateItemAttachmentRequest>,
        HashMap<String, String>,
    ),
    McpError,
> {
    let attachments = passwords_gateway_data(
        api_client
            .attachment_list(&source.vault_id, &source_item_id)
            .await,
    )
    .await?
    .data;
    let mut requests = Vec::with_capacity(attachments.len());
    let mut id_map = HashMap::with_capacity(attachments.len());

    for attachment in attachments {
        let source_attachment_id = attachment.attachment_id;
        let attachment_with_blob = passwords_gateway_data(
            api_client
                .attachment_get(&source.vault_id, &source_item_id, &source_attachment_id)
                .await,
        )
        .await?
        .data;
        let metadata = decrypt_attachment_metadata_with_blob(
            &source.key,
            source_item_id,
            &attachment_with_blob,
        )?;
        let plaintext =
            decrypt_attachment_blob(&source.key, source_item_id, &attachment_with_blob)?;
        let target_attachment_id = Uuid::new_v4();
        let create_request = build_attachment_create_request(
            &target.key,
            target_item_id,
            target_attachment_id,
            &metadata.filename,
            metadata.content_type.as_deref(),
            &plaintext,
        )?;
        id_map.insert(
            source_attachment_id.to_string(),
            target_attachment_id.to_string(),
        );
        requests.push(seren::DuplicateItemAttachmentRequest {
            attachment_id: target_attachment_id,
            blob: create_request.blob,
            content_type_ciphertext: create_request.content_type_ciphertext,
            digest_ciphertext: create_request.digest_ciphertext,
            filename_ciphertext: create_request.filename_ciphertext,
            source_attachment_id,
            wrapped_content_key: create_request.wrapped_content_key,
        });
    }

    Ok((requests, id_map))
}

async fn move_item_attachments(
    api_client: &seren::Client,
    source: &seren_secrets_resolver::vault::DecryptedVault,
    item_id: Uuid,
    target: &seren_secrets_resolver::vault::DecryptedVault,
) -> Result<Vec<seren::MoveItemAttachmentRequest>, McpError> {
    let attachments =
        passwords_gateway_data(api_client.attachment_list(&source.vault_id, &item_id).await)
            .await?
            .data;
    attachments
        .iter()
        .map(|attachment| {
            let rewrapped =
                rewrap_attachment_for_rotation(&source.key, &target.key, item_id, attachment)?;
            Ok(seren::MoveItemAttachmentRequest {
                attachment_id: rewrapped.attachment_id,
                content_type_ciphertext: rewrapped.content_type_ciphertext,
                filename_ciphertext: rewrapped.filename_ciphertext,
                wrapped_content_key: rewrapped.wrapped_content_key,
            })
        })
        .collect()
}

fn encrypt_tags_for_transfer(
    vault_key: &VaultKey,
    item_id: Uuid,
    tags: &[String],
) -> Result<Option<String>, McpError> {
    if tags.is_empty() {
        Ok(None)
    } else {
        Ok(Some(
            BASE64.encode(
                encrypt_tags(vault_key, item_id.as_bytes(), tags)
                    .map_err(|_| McpError::invalid_request("Could not encrypt item tags", None))?,
            ),
        ))
    }
}

fn ensure_distinct_transfer_vaults(
    source_vault_id: Uuid,
    target_vault_id: Uuid,
) -> Result<(), McpError> {
    if source_vault_id == target_vault_id {
        return Err(McpError::invalid_request(
            "target vault must be different from source vault",
            None,
        ));
    }
    Ok(())
}

const DEFAULT_SEREN_PASSWORDS_URL: &str = "https://passwords.serendb.com";
const PASSWORDS_URL_ENV: &str = "SEREN_PASSWORDS_URL";
const HOSTED_PASSWORDS_SIGNING_HANDOFF_REASON: &str =
    "This action requires the account signing key, which hosted MCP does not hold.";
const HOSTED_PASSWORDS_BULK_PLAINTEXT_HANDOFF_REASON: &str = "Bulk plaintext import and export must be performed in the browser so hosted MCP does not receive whole-vault plaintext.";

fn hosted_membership_handoff_unavailable(
    identity_kind: &str,
    already_member: bool,
) -> Option<&'static str> {
    if already_member {
        return Some(
            "Identity already has an active membership; use passwords_membership_update_access",
        );
    }
    if identity_kind != "user" && identity_kind != "agent" {
        return Some("Hosted membership handoff supports user and agent identities only");
    }
    None
}

fn hosted_membership_update_handoff_unavailable(
    identity_kind: &str,
    current_access: Option<seren::AccessLevel>,
    requested_access: seren::AccessLevel,
) -> Option<&'static str> {
    if identity_kind != "user" && identity_kind != "agent" {
        return Some("Hosted membership handoff supports user and agent identities only");
    }
    match current_access {
        None => Some("Identity does not have an active membership in this vault"),
        Some(access) if access == requested_access => {
            Some("Identity already has the requested access level")
        }
        Some(_) => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HostedDelegationStatus {
    Pending,
    /// The owner approved, but the server has not applied the grants yet.
    Approved,
    /// The server applied the approved grants; only this state can be finalized.
    Applied,
    Denied,
    Expired,
}

#[derive(Debug, Clone)]
struct HostedDelegationSnapshot {
    request_id: Uuid,
    user_id: Uuid,
    agent_kem_public: String,
    agent_signing_public: String,
    display_name: String,
    status: HostedDelegationStatus,
    granted_vault_ids: Vec<Uuid>,
    identity_id: Option<Uuid>,
    expires_at: jiff::Timestamp,
}

#[derive(Debug, Clone)]
struct CreatedHostedDelegation {
    request_id: Uuid,
    expires_at: jiff::Timestamp,
    consent_capability: String,
}

struct HostedVaultAccessCreate<'a> {
    request_id: Uuid,
    user_id: Uuid,
    display_name: &'a str,
    kem_public: &'a str,
    signing_public: &'a str,
    supersedes_request_id: Option<Uuid>,
}

struct HostedVaultAccessCreateRequest<'a> {
    organization_id: Uuid,
    request_id: Uuid,
    user_id: Uuid,
    display_name: &'a str,
    kem_public: &'a str,
    signing_public: &'a str,
    expires_at: jiff::Timestamp,
    supersedes_request_id: Option<Uuid>,
}

fn hosted_status_from_policy(status: DelegationPolicyRequestStatus) -> HostedDelegationStatus {
    match status {
        DelegationPolicyRequestStatus::Pending
        | DelegationPolicyRequestStatus::PartiallyApproved => HostedDelegationStatus::Pending,
        DelegationPolicyRequestStatus::Approved => HostedDelegationStatus::Approved,
        DelegationPolicyRequestStatus::Applied => HostedDelegationStatus::Applied,
        DelegationPolicyRequestStatus::Declined => HostedDelegationStatus::Denied,
        DelegationPolicyRequestStatus::Expired
        | DelegationPolicyRequestStatus::Cancelled
        | DelegationPolicyRequestStatus::Superseded
        | DelegationPolicyRequestStatus::Conflicted => HostedDelegationStatus::Expired,
        // A status this version doesn't know grants nothing; keep waiting.
        DelegationPolicyRequestStatus::Other(_) => HostedDelegationStatus::Pending,
    }
}

fn hosted_delegation_snapshot(
    request: seren::DelegationPolicyRequestView,
) -> HostedDelegationSnapshot {
    HostedDelegationSnapshot {
        request_id: request.request_id,
        user_id: request.requester_user_id,
        agent_kem_public: request.agent_kem_public,
        agent_signing_public: request.agent_signing_public,
        display_name: request.agent_display_name,
        status: hosted_status_from_policy(request.status),
        granted_vault_ids: request
            .effective_vault_access
            .into_iter()
            .map(|access| access.vault_id)
            .collect(),
        identity_id: Some(request.agent_identity_id),
        expires_at: request.grant_expires_at.unwrap_or(request.expires_at),
    }
}

fn created_hosted_delegation(
    response: seren::DataResponseDelegationPolicyRequestCreated,
    create: &HostedVaultAccessCreate<'_>,
) -> Result<CreatedHostedDelegation, String> {
    let record = &response.data.request;
    if record.request_id != create.request_id
        || record.requester_user_id != create.user_id
        || record.agent_kem_public != create.kem_public
        || record.agent_signing_public != create.signing_public
    {
        return Err("Hosted access request binding mismatch".to_owned());
    }
    let consent_capability = response
        .data
        .participant_capabilities
        .into_iter()
        .next()
        .map(|capability| capability.participant_capability)
        .ok_or_else(|| "delegation create returned no participant capability".to_string())?;
    Ok(CreatedHostedDelegation {
        request_id: response.data.request.request_id,
        expires_at: response.data.request.expires_at,
        consent_capability,
    })
}

fn hosted_vault_access_create_request(
    create: HostedVaultAccessCreateRequest<'_>,
) -> seren::CreateDelegationPolicyRequest {
    seren::CreateDelegationPolicyRequest {
        agent_display_name: Some(create.display_name.to_owned()),
        agent_identity_id: None,
        agent_kem_public: Some(create.kem_public.to_owned()),
        agent_signing_public: Some(create.signing_public.to_owned()),
        agent_target_kind: seren::DelegationAgentTargetKind::Bootstrap,
        allowed_access_levels: vec![seren::AccessLevel::Read, seren::AccessLevel::Write],
        deployment_id: None,
        deployment_revision_id: None,
        destination_organization_id: create.organization_id,
        expires_at: create.expires_at,
        nonce: create.request_id.to_string(),
        participants: vec![seren::DelegationPolicyParticipantInput {
            allowed_vault_ids: Vec::new(),
            can_revoke: None,
            environment_names: Vec::new(),
            expected_identity_id: None,
            expected_organization_id: Some(create.organization_id),
            expected_user_id: Some(create.user_id),
            field_groups: Vec::new(),
            metadata_only: Some(false),
            participant_id: None,
            role: "owner".to_string(),
            stage: 1,
        }],
        policy: seren::DelegationApprovalPolicy {
            allow_cross_organization: Some(false),
            allow_same_principal_across_roles: None,
            stages: vec![seren::DelegationPolicyStage {
                execution: seren::DelegationStageExecution::Sequential,
                requirements: vec![seren::DelegationRoleRequirement {
                    approval: seren::DelegationApprovalRule::AllOf,
                    metadata_only: false,
                    role: "owner".to_string(),
                }],
                stage: 1,
            }],
        },
        request_id: Some(create.request_id),
        requested_fields: Vec::new(),
        result_id: None,
        scope_kind: seren::DelegationPolicyScopeKind::VaultAccess,
        supersedes_request_id: create.supersedes_request_id,
    }
}

async fn hosted_passwords_destination_organization(
    client: &seren::Client,
) -> Result<Uuid, McpError> {
    let organizations = match client.list_organizations().await {
        Ok(response) => response.into_inner(),
        Err(error) => return Err(crate::server::seren_error_to_mcp_error(error).await),
    };
    organizations
        .data
        .first()
        .map(|organization| organization.id)
        .ok_or_else(|| {
            McpError::invalid_request(
                "No organization found for this credential. Cannot start hosted vault access.",
                None,
            )
        })
}

/// Fragment key the grant page reads. Desktop's `agentDelegationApprovalUrl`
/// uses the same key via `URLSearchParams({ capability })`.
const GRANT_CAPABILITY_FRAGMENT_KEY: &str = "capability";

/// Build the browser handoff URL for a hosted participant capability.
///
/// The capability travels in the URL fragment under
/// `GRANT_CAPABILITY_FRAGMENT_KEY`. Fragments are not sent to the server, so
/// the bearer value stays out of request logs, referrers, and analytics. The
/// value is percent-encoded so reserved characters cannot be read as extra
/// fragment parameters. A capability is required: the policy grant route
/// cannot resolve a request id alone.
fn hosted_passwords_consent_url(consent_capability: &str) -> Result<String, McpError> {
    if consent_capability.is_empty() {
        return Err(hosted_passwords_missing_capability_error());
    }
    let base = hosted_seren_passwords_url()?;
    Ok(format!(
        "{base}/grant#{GRANT_CAPABILITY_FRAGMENT_KEY}={}",
        urlencoding::encode(consent_capability)
    ))
}

/// Error for a pending hosted record whose participant capability was never
/// stored. Recovery is a fresh request.
fn hosted_passwords_missing_capability_error() -> McpError {
    McpError::invalid_request(
        "This hosted access request has no usable approval capability. Call passwords_request_access with force=true to open a new consent URL.",
        None,
    )
}

/// Answer for a request the owner approved whose grants the server has not
/// applied yet: nothing is saved or revoked, and the request stays outstanding.
fn approval_finishing_result(record: &HostedDelegationSnapshot) -> serde_json::Value {
    serde_json::json!({
        "status": "approval_finishing",
        "request_id": record.request_id,
        "expires_at": record.expires_at,
        "next_step": APPROVAL_FINISHING_NEXT_STEP,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingHostedAccessAction {
    Replace,
    ReturnConsent,
}

fn pending_hosted_access_action(
    force: bool,
    status: HostedDelegationStatus,
    has_consent_capability: bool,
) -> PendingHostedAccessAction {
    if force
        || status == HostedDelegationStatus::Denied
        || status == HostedDelegationStatus::Expired
        || status == HostedDelegationStatus::Pending && !has_consent_capability
    {
        PendingHostedAccessAction::Replace
    } else {
        PendingHostedAccessAction::ReturnConsent
    }
}

fn hosted_passwords_ui_action_result(
    action: &str,
    reason: &str,
    action_url: String,
) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![crate::server::json_content(
        &serde_json::json!({
            "status": "ui_action_required",
            "action": action,
            "reason": reason,
            "action_url": action_url,
        }),
    )?]))
}

fn hosted_passwords_home_action_url(
    action: &str,
    query: &[(&str, String)],
) -> Result<String, McpError> {
    hosted_passwords_ui_action_url("/", action, query)
}

fn hosted_passwords_vault_action_url(
    vault_id: Uuid,
    action: &str,
    query: &[(&str, String)],
) -> Result<String, McpError> {
    hosted_passwords_ui_action_url(&format!("/vault/{vault_id}"), action, query)
}

fn hosted_passwords_ui_action_url(
    path: &str,
    action: &str,
    query: &[(&str, String)],
) -> Result<String, McpError> {
    let base = hosted_seren_passwords_url()?;
    let mut url = reqwest::Url::parse(&base)
        .map_err(|e| McpError::internal_error(format!("Invalid passwords URL: {e}"), None))?;
    url.set_path(path);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("action", action);
        for (key, value) in query {
            pairs.append_pair(key, value);
        }
    }
    Ok(url.to_string())
}

fn passwords_access_level_param(access_level: &PasswordsAccessLevel) -> &'static str {
    match access_level {
        PasswordsAccessLevel::Read => "read",
        PasswordsAccessLevel::Write => "write",
        PasswordsAccessLevel::Admin => "admin",
    }
}

fn vault_approval_mode_param(mode: &seren::VaultApprovalMode) -> &'static str {
    match mode {
        seren::VaultApprovalMode::Never => "never",
        seren::VaultApprovalMode::SensitiveOnly => "sensitive_only",
        seren::VaultApprovalMode::Always => "always",
    }
}

fn hosted_seren_passwords_url() -> Result<String, McpError> {
    let raw = match std::env::var(PASSWORDS_URL_ENV) {
        Ok(value) if !value.trim().is_empty() => value,
        Ok(_) | Err(std::env::VarError::NotPresent) => DEFAULT_SEREN_PASSWORDS_URL.to_string(),
        Err(e) => {
            return Err(McpError::internal_error(
                format!("invalid {PASSWORDS_URL_ENV}: {e}"),
                None,
            ));
        }
    };
    let trimmed = raw.trim().trim_end_matches('/').to_string();
    let url = reqwest::Url::parse(&trimmed)
        .map_err(|_| McpError::internal_error(format!("invalid {PASSWORDS_URL_ENV}"), None))?;
    if url.host_str().is_none() {
        return Err(McpError::internal_error(
            format!("{PASSWORDS_URL_ENV} must be an absolute http or https URL"),
            None,
        ));
    }
    let is_https = url.scheme() == "https";
    let is_loopback_http = url.scheme() == "http" && url_is_loopback(&url);
    if !is_https && !is_loopback_http {
        return Err(McpError::internal_error(
            format!("{PASSWORDS_URL_ENV} must use https except for loopback URLs"),
            None,
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(McpError::internal_error(
            format!("{PASSWORDS_URL_ENV} must not include a query string or fragment"),
            None,
        ));
    }
    Ok(trimmed)
}

fn url_is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|addr| addr.is_loopback())
}

/// Read the account master password from a secure source for user-mode unlock.
///
/// The master password is sourced outside tool arguments, wrapped in
/// `Zeroizing`, and never logged. Mirrors the CLI `read_master_password`.
pub(crate) async fn read_master_password(
    master_password_file: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, McpError> {
    if let Some(path) = master_password_file {
        let path = path.to_path_buf();
        let password = tokio::task::spawn_blocking(move || {
            let mut value = std::fs::read_to_string(&path).map_err(|e| {
                McpError::internal_error(
                    format!(
                        "failed to read master password file {}: {e}",
                        path.display()
                    ),
                    None,
                )
            })?;
            strip_one_terminal_newline(&mut value);
            if value.is_empty() {
                return Err(McpError::invalid_request(
                    format!("master password file {} is empty", path.display()),
                    None,
                ));
            }
            Ok(value)
        })
        .await
        .map_err(|e| McpError::internal_error(e.to_string(), None))??;
        validate_master_password(&password)?;
        return Ok(Zeroizing::new(password.into_bytes()));
    }

    if let Ok(value) = std::env::var("SEREN_PASSWORDS_MASTER_PASSWORD")
        && !value.is_empty()
    {
        validate_master_password(&value)?;
        return Ok(Zeroizing::new(value.into_bytes()));
    }

    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let password = tokio::task::spawn_blocking(|| {
            rpassword::prompt_password("Seren Passwords master password: ")
        })
        .await
        .map_err(|e| McpError::internal_error(e.to_string(), None))?
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        validate_master_password(&password)?;
        return Ok(Zeroizing::new(password.into_bytes()));
    }

    Err(McpError::invalid_request(
        "No master password source: set SEREN_PASSWORDS_MASTER_PASSWORD, start local MCP with --passwords-master-password-file, or run with an attached terminal.",
        None,
    ))
}

fn validate_master_password(password: &str) -> Result<(), McpError> {
    if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(McpError::invalid_request(
            format!("master password must be at least {MIN_MASTER_PASSWORD_LEN} characters"),
            None,
        ));
    }
    Ok(())
}

fn strip_one_terminal_newline(value: &mut String) {
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    } else if value.ends_with('\r') {
        value.pop();
    }
}

/// Map `VaultClient` errors without surfacing upstream response bodies.
pub(crate) fn vault_err(e: seren_secrets_resolver::ResolverError) -> McpError {
    use seren_secrets_resolver::ResolverError;
    match e {
        // The vault requires per-item approval for this read. Surface the
        // pending request id (never a secret) so the caller can approve it
        // out-of-band and retry, rather than seeing an opaque 403.
        ResolverError::ApprovalRequired { request_id } => McpError::invalid_request(
            format!(
                "Approval required for this item. A request ({request_id}) is pending; approve it in your Seren Passwords app, then retry."
            ),
            Some(serde_json::json!({
                "approval_required": true,
                "approval_request_id": request_id,
            })),
        ),
        ResolverError::ServerError { status, .. } => {
            McpError::internal_error(format!("vault server returned status {status}"), None)
        }
        ResolverError::InvalidUri(_) => McpError::invalid_request(
            "Seren Passwords is misconfigured. Set SEREN_PASSWORDS_API_URL to the public HTTPS Seren Passwords gateway URL.",
            Some(serde_json::json!({
                "configuration_error": true,
                "env": "SEREN_PASSWORDS_API_URL",
            })),
        ),
        other => McpError::internal_error(other.to_string(), None),
    }
}

/// Resolve a Seren Passwords publisher response into its typed wrapper.
///
/// These control ops reach Seren Passwords through the Seren publisher
/// gateway, which wraps the upstream `DataResponse<T>` in a metered envelope.
/// The generated SDK methods deserialize the direct `DataResponse<T>` shape, so
/// the gateway envelope is unwrapped here when it appears.
pub(crate) async fn passwords_gateway_data<T>(
    result: Result<seren::ResponseValue<T>, seren::Error<()>>,
) -> Result<T, McpError>
where
    T: serde::de::DeserializeOwned,
{
    match result {
        Ok(response) => Ok(response.into_inner()),
        Err(seren::Error::InvalidResponsePayload(bytes, _)) => {
            crate::server::decode_publisher_gateway_body::<T>(&bytes).map_err(|err| {
                McpError::internal_error(format!("Vault gateway error: {err}"), None)
            })
        }
        Err(e) => Err(crate::server::seren_error_to_mcp_error(e).await),
    }
}

/// One vault item field the user chose for a requested environment name.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct DelegationFieldChoice {
    /// Requested environment name this item field fills.
    pub environment_name: String,
    /// Vault holding the item.
    pub vault_id: Uuid,
    /// Item whose field the Employee may read.
    pub item_id: Uuid,
    /// Field of the item, for example `password` or `api_key`.
    pub field: String,
}

/// Approve a managed agent's Seren Passwords setup from this client with the
/// unlocked user's own keys, instead of the hosted Seren Passwords page.
///
/// Core hands the setup's user its setup credential (which retires the
/// setup's launch link), Passwords turns it into a participant capability for
/// the Employee's identity, and the approval itself is signed locally.
/// The setup's immutable binding is checked before Core retires the link.
pub async fn approve_deployment_setup_locally(
    client: &seren::Client,
    kem_private: &IdentityKemPrivateKey,
    signing_private: &IdentitySigningPrivateKey,
    organization_id: Uuid,
    deployment_id: Uuid,
    setup_id: Uuid,
    choices: &[DelegationFieldChoice],
) -> Result<seren::DelegationPolicyRequestView, McpError> {
    let binding = client
        .managed_agent_secrets_setup_binding(&organization_id, &setup_id)
        .await
        .map_err(|_| McpError::invalid_request("Could not verify the setup binding.", None))?
        .into_inner()
        .data;
    if binding.setup_id != setup_id || binding.deployment_id != deployment_id {
        return Err(McpError::invalid_request(
            "This setup does not match the selected Employee.",
            None,
        ));
    }
    if matches!(
        binding.target,
        seren::ManagedSecretsApplyTarget::VaultProvisioning { .. }
            | seren::ManagedSecretsApplyTarget::VaultReadAccess
    ) {
        return Err(McpError::invalid_request(
            "Open the launch link in Seren Passwords to approve vault creation or access.",
            None,
        ));
    }
    if choices.is_empty() {
        return Err(McpError::invalid_params(
            "Choose an item field for each requested name",
            None,
        ));
    }
    let local = client
        .managed_agent_secrets_setup_local_approval(&organization_id, &setup_id)
        .await
        .map_err(|error| {
            McpError::invalid_request(
                format!("Seren could not hand over this setup for local approval: {error}. Start the setup again with start_seren_agent_passwords_setup."),
                None,
            )
        })?
        .into_inner()
        .data;
    let setup_token = Zeroizing::new(local.setup_token);
    let context = match client
        .managed_agent_secrets_setup_context(
            &organization_id,
            &setup_id,
            &seren::AccessManagedAgentSecretsSetupRequest {
                setup_token: setup_token.to_string(),
            },
        )
        .await
    {
        Ok(response) => response.into_inner().data,
        Err(error) => return Err(crate::server::seren_error_to_mcp_error(error).await),
    };
    if context.setup_id != setup_id
        || context.organization_id != organization_id
        || context.deployment_id != binding.deployment_id
        || context.requirements.deployment_id != binding.deployment_id
    {
        return Err(McpError::invalid_request(
            "Seren returned a different setup",
            None,
        ));
    }
    if context.requirements.vault_provisioning.is_some()
        || context.requirements.requested_fields.is_empty()
    {
        return Err(unsupported_vault_setup());
    }
    let agent_identity_id = match context.agent_identity_id {
        Some(identity_id) => identity_id,
        None => {
            ensure_hosted_employee_identity(
                client,
                signing_private,
                context.deployment_id,
                &context.deployment_name,
            )
            .await?
        }
    };
    let created = passwords_gateway_data(
        client
            .delegation_create_managed_agent_setup(&seren::CreateManagedAgentDelegationRequest {
                agent_identity_id,
                setup_id,
                setup_token: setup_token.to_string(),
            })
            .await,
    )
    .await?
    .data;
    if created.request.scope_kind != seren::DelegationPolicyScopeKind::SecretFields
        || created.request.vault_provisioning.is_some()
        || created.request.completion.is_some()
    {
        return Err(unsupported_vault_setup());
    }
    if created.request.request_id != setup_id
        || created.request.destination_organization_id != organization_id
        || created.request.deployment_id != Some(binding.deployment_id)
        || created.request.deployment_revision_id != Some(context.requirements.active_revision_id)
        || created.request.agent_identity_id != agent_identity_id
    {
        return Err(McpError::invalid_request(
            "Seren Passwords returned a different setup or Employee.",
            None,
        ));
    }
    let [participant]: [_; 1] = created
        .participant_capabilities
        .try_into()
        .map_err(|_| McpError::invalid_request("Expected one participant for this setup.", None))?;
    let capability = Zeroizing::new(participant.participant_capability);
    approve_delegation_contribution(
        client,
        kem_private,
        signing_private,
        &capability,
        &LocalApprovalTarget {
            setup_id,
            organization_id,
            deployment_id: context.deployment_id,
            revision_id: context.requirements.active_revision_id,
            participant_id: participant.participant_id,
            agent_identity_id,
        },
        choices,
    )
    .await
}

struct LocalApprovalTarget {
    setup_id: Uuid,
    organization_id: Uuid,
    deployment_id: Uuid,
    revision_id: Uuid,
    participant_id: Uuid,
    agent_identity_id: Uuid,
}

fn unsupported_vault_setup() -> McpError {
    // Local handoff retires the original launch link.
    McpError::invalid_request(
        "Local approval only supports secret fields. Get a fresh launch link and approve this setup in Seren Passwords.",
        None,
    )
}

/// Ensure the Employee's hosted Passwords identity, signed by the user as the
/// Passwords web app does before it creates the setup request.
async fn ensure_hosted_employee_identity(
    client: &seren::Client,
    signing_private: &IdentitySigningPrivateKey,
    deployment_id: Uuid,
    display_name: &str,
) -> Result<Uuid, McpError> {
    let key_provenance = serde_json::json!({
        "kind": "managed_agent",
        "context": format!("managed-deployment:{deployment_id}"),
        "deployment_id": deployment_id,
    });
    let issued_at = jiff::Timestamp::now().as_second();
    let nonce = Uuid::new_v4().to_string();
    let canonical = serde_json::to_vec(&serde_json::json!({
        "display_name": display_name,
        "key_provenance": key_provenance,
        "issued_at": issued_at,
        "nonce": nonce,
    }))
    .map_err(|_| McpError::internal_error("Could not encode the Employee identity", None))?;
    let signature = seren_secrets_crypto::signing::sign(signing_private, &canonical);
    Ok(passwords_gateway_data(
        client
            .agent_identity_ensure_hosted(&seren::CreateHostedAgentIdentityRequest {
                display_name: display_name.to_string(),
                issued_at,
                key_provenance,
                nonce,
                signature: BASE64.encode(signature),
            })
            .await,
    )
    .await?
    .data
    .identity_id)
}

/// Approve one participant's share of a Seren Passwords delegation with the
/// unlocked user's own keys, as the Passwords web app does in its grant page.
///
/// The signed bytes are built locally from the participant context and the
/// user's choices. The service's canonical payload must equal them byte for
/// byte. A difference stops the contribution signature.
async fn approve_delegation_contribution(
    client: &seren::Client,
    kem_private: &IdentityKemPrivateKey,
    signing_private: &IdentitySigningPrivateKey,
    participant_capability: &str,
    target: &LocalApprovalTarget,
    choices: &[DelegationFieldChoice],
) -> Result<seren::DelegationPolicyRequestView, McpError> {
    let context = passwords_gateway_data(
        client
            .delegation_participant_context(&seren::DelegationParticipantContextRequest {
                participant_capability: participant_capability.to_string(),
            })
            .await,
    )
    .await?
    .data;
    if context.request_id != target.setup_id
        || context.destination_organization_id != target.organization_id
        || context.deployment_id != Some(target.deployment_id)
        || context.deployment_revision_id != Some(target.revision_id)
        || context.participant.participant_id != target.participant_id
        || context.agent_identity_id != target.agent_identity_id
    {
        return Err(McpError::invalid_request(
            "Seren Passwords returned a different setup or Employee.",
            None,
        ));
    }
    if context.scope_kind != seren::DelegationPolicyScopeKind::SecretFields
        || context.requested_fields.is_empty()
        || context.vault_provisioning.is_some()
        || context
            .recorded_contribution
            .as_ref()
            .is_some_and(|recorded| recorded.vault_provisioning.is_some())
        || context
            .requested_fields
            .iter()
            .any(|field| field.source == Some(seren::DelegationRequestedFieldSource::BrowserUse))
    {
        return Err(unsupported_vault_setup());
    }
    if let Some(recorded) = &context.recorded_contribution
        && !matches_recorded_approval(recorded, choices, &context.requested_fields)
    {
        return Err(McpError::invalid_request(
            "The recorded approval does not match the selected fields. Review it in Seren Passwords.",
            None,
        ));
    }
    let (contribution_id, decision, mappings, vault_grants) =
        match context.recorded_contribution.clone() {
            // A recorded answer is resent unchanged: its sealed key wraps
            // cannot be rebuilt to the same bytes.
            Some(recorded) => (
                recorded.contribution_id,
                recorded.decision,
                recorded.mappings,
                recorded.vault_grants,
            ),
            None => {
                if context.participant.status != seren::DelegationParticipantStatus::Pending {
                    return Err(McpError::invalid_request(
                        "This setup approval was already answered.",
                        None,
                    ));
                }
                let (mappings, vault_grants) = build_field_approval_material(
                    client,
                    kem_private,
                    signing_private,
                    &context,
                    choices,
                )
                .await?;
                (
                    Uuid::new_v4(),
                    seren::DelegationContributionDecision::Approve,
                    mappings,
                    vault_grants,
                )
            }
        };
    let draft = seren::DelegationContributionDraft {
        acknowledged_destination_organization_id: context.destination_organization_id,
        contribution_id,
        decision,
        mappings,
        participant_capability: participant_capability.to_string(),
        vault_grants,
        vault_provisioning: None,
    };
    let contribution = delegation_contribution(&context, &draft)?;
    let local_payload =
        agent_delegation_policy::agent_delegation_contribution_payload(contribution.clone())
            .map_err(|_| McpError::invalid_request("Could not build the approval payload", None))?;
    let server_payload = passwords_gateway_data(client.delegation_signing_payload(&draft).await)
        .await?
        .data;
    if BASE64.encode(&local_payload) != server_payload.payload_b64 {
        return Err(McpError::invalid_request(
            "Seren Passwords asked to sign a different approval. The contribution was not signed.",
            None,
        ));
    }
    let signature =
        agent_delegation_policy::sign_agent_delegation_contribution(signing_private, contribution)
            .map_err(|_| McpError::invalid_request("Could not sign the approval", None))?;
    let submit = seren::SubmitDelegationContributionRequest {
        acknowledged_destination_organization_id: draft.acknowledged_destination_organization_id,
        contribution_id: draft.contribution_id,
        contribution_signature: BASE64.encode(signature),
        decision: draft.decision,
        mappings: draft.mappings,
        participant_capability: draft.participant_capability,
        vault_grants: draft.vault_grants,
        vault_provisioning: draft.vault_provisioning,
    };
    Ok(
        passwords_gateway_data(client.delegation_contribute(&submit).await)
            .await?
            .data,
    )
}

// A retry can reuse the sealed material only for the same field choices and read grants.
fn matches_recorded_approval(
    recorded: &seren::DelegationRecordedContribution,
    choices: &[DelegationFieldChoice],
    fields: &[seren::DelegationRequestedField],
) -> bool {
    if recorded.decision != seren::DelegationContributionDecision::Approve
        || recorded.mappings.len() != choices.len()
        || fields.len() != choices.len()
    {
        return false;
    }
    let mut selected: HashMap<_, _> = choices
        .iter()
        .map(|choice| (choice.environment_name.as_str(), choice))
        .collect();
    let mut vaults = HashSet::new();
    for mapping in &recorded.mappings {
        let Some(choice) = selected.remove(mapping.environment_name.as_str()) else {
            return false;
        };
        if mapping.vault_id != choice.vault_id
            || mapping.item_id != choice.item_id
            || mapping.field != choice.field
            || !fields.iter().any(|field| {
                field.environment_name == mapping.environment_name
                    && field.field_group == mapping.field_group
            })
        {
            return false;
        }
        vaults.insert(choice.vault_id);
    }
    recorded.vault_grants.len() == vaults.len()
        && recorded.vault_grants.iter().all(|grant| {
            grant.access_level == seren::AccessLevel::Read && vaults.remove(&grant.vault_id)
        })
}

async fn build_field_approval_material(
    client: &seren::Client,
    kem_private: &IdentityKemPrivateKey,
    signing_private: &IdentitySigningPrivateKey,
    context: &seren::DelegationPolicyParticipantContextView,
    choices: &[DelegationFieldChoice],
) -> Result<
    (
        Vec<seren::DelegationFieldMapping>,
        Vec<seren::DelegationPolicyVaultGrant>,
    ),
    McpError,
> {
    let requested: HashMap<&str, &seren::DelegationRequestedField> = context
        .requested_fields
        .iter()
        .map(|field| (field.environment_name.as_str(), field))
        .collect();
    let mut chosen = HashSet::new();
    for choice in choices {
        if !requested.contains_key(choice.environment_name.as_str()) {
            return Err(McpError::invalid_params(
                format!("{} is not requested by this setup", choice.environment_name),
                None,
            ));
        }
        if !chosen.insert(choice.environment_name.as_str()) {
            return Err(McpError::invalid_params(
                format!("{} is chosen more than once", choice.environment_name),
                None,
            ));
        }
    }
    if let Some(missing) = context
        .requested_fields
        .iter()
        .find(|field| !chosen.contains(field.environment_name.as_str()))
    {
        return Err(McpError::invalid_params(
            format!("Choose an item field for {}", missing.environment_name),
            None,
        ));
    }

    let agent_kem_public =
        decode_kem_public_key_field("agent_kem_public", &context.agent_kem_public)?;
    let sync = passwords_gateway_data(client.sync_get().await).await?.data;
    let mut vault_keys: HashMap<Uuid, VaultKey> = HashMap::new();
    for vault_id in choices.iter().map(|choice| choice.vault_id) {
        if vault_keys.contains_key(&vault_id) {
            continue;
        }
        let wrapped = sync
            .vaults
            .iter()
            .find(|vault| vault.vault_id == vault_id)
            .and_then(|vault| vault.wrapped_vault_key.as_deref())
            .ok_or_else(|| {
                McpError::invalid_params(format!("Vault {vault_id} is not available"), None)
            })?;
        let key = unwrap_vault_key(
            kem_private,
            &decode_passwords_b64_field("wrapped_vault_key", wrapped)?,
        )
        .map_err(|_| McpError::invalid_request("Could not unwrap vault key", None))?;
        vault_keys.insert(vault_id, key);
    }

    let mut mappings = Vec::with_capacity(choices.len());
    for choice in choices {
        let vault_key = &vault_keys[&choice.vault_id];
        let record = fetch_password_item_record(client, choice.vault_id, choice.item_id).await?;
        ensure_item_record_matches(&record, choice.vault_id, choice.item_id)?;
        let content_key = unwrap_item_content_key(
            vault_key,
            choice.item_id.as_bytes(),
            &decode_passwords_b64_field("content_key_wrap", &record.content_key_wrap)?,
        )
        .map_err(|_| McpError::invalid_request("Could not unwrap item content key", None))?;
        mappings.push(seren::DelegationFieldMapping {
            environment_name: choice.environment_name.clone(),
            field: choice.field.clone(),
            field_group: requested[choice.environment_name.as_str()]
                .field_group
                .clone(),
            item_id: choice.item_id,
            item_key_wrap: BASE64.encode(seren_secrets_crypto::kem::seal(
                &agent_kem_public,
                content_key.as_bytes(),
            )),
            vault_id: choice.vault_id,
        });
    }

    let mut vault_grants = Vec::with_capacity(vault_keys.len());
    for (vault_id, vault_key) in &vault_keys {
        let wrapped_vault_key = wrap_vault_key_for_identity(vault_key, &agent_kem_public);
        vault_grants.push(seren::DelegationPolicyVaultGrant {
            access_level: seren::AccessLevel::Read,
            granted_signature: membership_grant_signature(
                signing_private,
                *vault_id,
                context.agent_identity_id,
                seren::AccessLevel::Read,
                &wrapped_vault_key,
            ),
            vault_id: *vault_id,
            wrapped_vault_key: BASE64.encode(&wrapped_vault_key),
        });
    }
    Ok((mappings, vault_grants))
}

/// The canonical contribution input, built from the participant context and
/// the draft exactly as the Passwords verifier rebuilds it.
fn delegation_contribution(
    context: &seren::DelegationPolicyParticipantContextView,
    draft: &seren::DelegationContributionDraft,
) -> Result<agent_delegation_policy::AgentDelegationContribution, McpError> {
    use agent_delegation_policy as policy;
    let access_level = |level: &seren::AccessLevel| match level {
        seren::AccessLevel::Read => policy::AgentDelegationAccessLevel::Read,
        seren::AccessLevel::Write => policy::AgentDelegationAccessLevel::Write,
        seren::AccessLevel::Admin => policy::AgentDelegationAccessLevel::Admin,
    };
    let stage = u16::try_from(context.participant.stage)
        .map_err(|_| McpError::invalid_request("Invalid participant stage", None))?;
    Ok(policy::AgentDelegationContribution {
        request_id: context.request_id,
        result_id: context.result_id,
        destination_organization_id: context.destination_organization_id,
        scope_kind: match context.scope_kind {
            seren::DelegationPolicyScopeKind::SecretFields => {
                policy::AgentDelegationScopeKind::SecretFields
            }
            seren::DelegationPolicyScopeKind::VaultAccess => {
                policy::AgentDelegationScopeKind::VaultAccess
            }
        },
        deployment_id: context.deployment_id,
        deployment_revision_id: context.deployment_revision_id,
        agent_identity_id: context.agent_identity_id,
        agent_target_kind: match context.agent_target_kind {
            seren::DelegationAgentTargetKind::Existing => {
                policy::AgentDelegationTargetKind::Existing
            }
            seren::DelegationAgentTargetKind::Bootstrap => {
                policy::AgentDelegationTargetKind::Bootstrap
            }
        },
        agent_kem_fingerprint: decode_passwords_b64_field(
            "agent_kem_fingerprint",
            &context.agent_kem_fingerprint,
        )?,
        agent_signing_fingerprint: decode_passwords_b64_field(
            "agent_signing_fingerprint",
            &context.agent_signing_fingerprint,
        )?,
        allowed_access_levels: context
            .allowed_access_levels
            .iter()
            .map(access_level)
            .collect(),
        request_nonce: context.nonce.clone(),
        expires_at_unix_seconds: context.expires_at.as_second(),
        participant_id: context.participant.participant_id,
        role: context.participant.role.clone(),
        stage,
        actor_organization_id: context.actor_organization_id,
        actor_user_id: context.actor_user_id,
        actor_identity_id: context.actor_identity_id,
        contribution_id: draft.contribution_id,
        decision: match draft.decision {
            seren::DelegationContributionDecision::Approve => {
                policy::AgentDelegationDecision::Approve
            }
            seren::DelegationContributionDecision::Decline => {
                policy::AgentDelegationDecision::Decline
            }
        },
        mappings: draft
            .mappings
            .iter()
            .map(|mapping| {
                Ok(policy::AgentDelegationFieldMapping {
                    environment_name: mapping.environment_name.clone(),
                    field_group: mapping.field_group.clone(),
                    vault_id: mapping.vault_id,
                    item_id: mapping.item_id,
                    field: mapping.field.clone(),
                    item_key_wrap: decode_passwords_b64_field(
                        "item_key_wrap",
                        &mapping.item_key_wrap,
                    )?,
                })
            })
            .collect::<Result<_, McpError>>()?,
        vault_grants: draft
            .vault_grants
            .iter()
            .map(|grant| {
                Ok(policy::AgentDelegationVaultGrant {
                    vault_id: grant.vault_id,
                    access_level: access_level(&grant.access_level),
                    wrapped_vault_key: decode_passwords_b64_field(
                        "wrapped_vault_key",
                        &grant.wrapped_vault_key,
                    )?,
                    granted_signature: decode_passwords_b64_field(
                        "granted_signature",
                        &grant.granted_signature,
                    )?,
                })
            })
            .collect::<Result<_, McpError>>()?,
        vault_provisioning: None,
    })
}

fn build_approval_wrapped_key(
    kem_private: &IdentityKemPrivateKey,
    context: &seren::ApproveContext,
) -> Result<Vec<u8>, McpError> {
    let requester_public = decode_kem_public_key(&context.requester_kem_public_key)?;
    let approver_wrapped_vault_key = decode_passwords_b64_field(
        "approver_wrapped_vault_key",
        &context.approver_wrapped_vault_key,
    )?;
    let vault_key = unwrap_vault_key(kem_private, &approver_wrapped_vault_key)
        .map_err(|_| McpError::invalid_request("Could not unwrap approval vault key", None))?;

    match context.target_kind {
        seren::ApprovalTargetKind::Vault => {
            Ok(wrap_vault_key_for_identity(&vault_key, &requester_public))
        }
        seren::ApprovalTargetKind::Item => {
            let item_id = context.item_id.ok_or_else(|| {
                McpError::invalid_request("Approval context missing item_id", None)
            })?;
            let content_key_wrap = context.content_key_wrap.as_ref().ok_or_else(|| {
                McpError::invalid_request("Approval context missing content_key_wrap", None)
            })?;
            let content_key_wrap =
                decode_passwords_b64_field("content_key_wrap", content_key_wrap)?;
            let content_key =
                unwrap_item_content_key(&vault_key, item_id.as_bytes(), &content_key_wrap)
                    .map_err(|_| {
                        McpError::invalid_request("Could not unwrap approval item key", None)
                    })?;
            Ok(seren_secrets_crypto::kem::seal(
                &requester_public,
                content_key.as_bytes(),
            ))
        }
        seren::ApprovalTargetKind::Copy => Err(McpError::invalid_request(
            "This request asks for a copy of a vault. Choose what to share in Seren Passwords.",
            None,
        )),
    }
}

fn decode_kem_public_key(encoded: &str) -> Result<IdentityKemPublicKey, McpError> {
    let bytes = decode_passwords_b64_field("requester_kem_public_key", encoded)?;
    IdentityKemPublicKey::from_slice(&bytes)
        .map_err(|_| McpError::invalid_request("Invalid requester KEM public key", None))
}

fn decode_kem_public_key_field(
    field: &'static str,
    encoded: &str,
) -> Result<IdentityKemPublicKey, McpError> {
    let bytes = decode_passwords_b64_field(field, encoded)?;
    IdentityKemPublicKey::from_slice(&bytes)
        .map_err(|_| McpError::invalid_request(format!("Invalid {field}"), None))
}

fn decode_passwords_b64_field(field: &'static str, encoded: &str) -> Result<Vec<u8>, McpError> {
    BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| McpError::invalid_request(format!("Invalid base64 field {field}"), None))
}

fn validate_passwords_import_metadata(params: &PasswordsVaultImportParams) -> Result<(), McpError> {
    if let Some(format) = params.format.as_deref()
        && format != PASSWORDS_EXPORT_FORMAT
    {
        return Err(McpError::invalid_params(
            format!("unsupported import format: {format}"),
            None,
        ));
    }
    if let Some(version) = params.version
        && version != PASSWORDS_EXPORT_VERSION
    {
        return Err(McpError::invalid_params(
            format!("unsupported import version: {version}"),
            None,
        ));
    }
    let exported_count = params
        .items
        .iter()
        .map(|item| item.attachments.as_ref().map(Vec::len).unwrap_or(0))
        .sum::<usize>();
    let exported_bytes = params
        .items
        .iter()
        .flat_map(|item| item.attachments.as_deref().unwrap_or(&[]))
        .map(|attachment| attachment.size_bytes)
        .sum::<usize>();
    let mut seen_attachment_ids = HashSet::new();
    for attachment_id in params
        .items
        .iter()
        .flat_map(|item| item.attachments.as_deref().unwrap_or(&[]))
        .filter_map(|attachment| attachment.attachment_id)
    {
        if !seen_attachment_ids.insert(attachment_id) {
            return Err(McpError::invalid_params(
                format!("import contains duplicate attachment_id: {attachment_id}"),
                None,
            ));
        }
    }
    if !params.attachments_included.unwrap_or(true) && exported_count > 0 {
        return Err(McpError::invalid_params(
            "import metadata says attachments are excluded but attachments were found",
            None,
        ));
    }
    if let Some(declared_count) = params.attachment_count
        && declared_count != exported_count
    {
        return Err(McpError::invalid_params(
            "import attachment_count does not match items",
            None,
        ));
    }
    if let Some(declared_bytes) = params.attachment_bytes
        && declared_bytes != exported_bytes
    {
        return Err(McpError::invalid_params(
            "import attachment_bytes does not match items",
            None,
        ));
    }
    Ok(())
}

fn membership_grant_signature(
    signing_private: &IdentitySigningPrivateKey,
    vault_id: Uuid,
    identity_id: Uuid,
    access_level: seren::AccessLevel,
    wrapped_vault_key: &[u8],
) -> String {
    let access_level_byte = match access_level {
        seren::AccessLevel::Read => {
            seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_READ
        }
        seren::AccessLevel::Write => {
            seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_WRITE
        }
        seren::AccessLevel::Admin => {
            seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_ADMIN
        }
    };

    BASE64.encode(
        seren_secrets_crypto::protocol::membership_grant::sign_membership_grant(
            signing_private,
            vault_id.as_bytes(),
            identity_id.as_bytes(),
            access_level_byte,
            wrapped_vault_key,
        ),
    )
}

async fn build_rotation_complete_request(
    client: &seren::Client,
    vault_id: Uuid,
    rotation_token: Uuid,
    kem_private: &IdentityKemPrivateKey,
    signing_private: &IdentitySigningPrivateKey,
) -> Result<seren::RotationCompleteRequest, McpError> {
    let sync = passwords_gateway_data(client.sync_get().await).await?.data;
    let vault = sync
        .vaults
        .iter()
        .find(|vault| vault.vault_id == vault_id)
        .ok_or_else(|| McpError::invalid_request("Vault is not available", None))?;
    let old_wrapped_key = vault
        .wrapped_vault_key
        .as_deref()
        .ok_or_else(|| McpError::invalid_request("Vault response missing wrapped key", None))?;
    let old_vault_key = unwrap_vault_key(
        kem_private,
        &decode_passwords_b64_field("wrapped_vault_key", old_wrapped_key)?,
    )
    .map_err(|_| McpError::invalid_request("Could not unwrap current vault key", None))?;
    let new_vault_key = generate_vault_key();
    let identities = sync
        .identities
        .iter()
        .map(|identity| (identity.identity_id, identity))
        .collect::<std::collections::HashMap<_, _>>();

    let memberships = sync
        .memberships
        .iter()
        .filter(|membership| membership.vault_id == vault_id && membership.revoked_at.is_none())
        .map(|membership| {
            let identity = identities.get(&membership.identity_id).ok_or_else(|| {
                McpError::invalid_request(
                    format!("Identity {} is not visible", membership.identity_id),
                    None,
                )
            })?;
            let recipient_public =
                decode_kem_public_key_field("kem_public_key", &identity.kem_public_key)?;
            let wrapped = wrap_vault_key_for_identity(&new_vault_key, &recipient_public);
            Ok(seren::RotationMembershipDto {
                access_level: membership.access_level,
                granted_signature: membership_grant_signature(
                    signing_private,
                    vault_id,
                    membership.identity_id,
                    membership.access_level,
                    &wrapped,
                ),
                identity_id: membership.identity_id,
                wrapped_vault_key: BASE64.encode(wrapped),
            })
        })
        .collect::<Result<Vec<_>, McpError>>()?;
    if memberships.is_empty() {
        return Err(McpError::invalid_request(
            "Vault has no active memberships to rotate",
            None,
        ));
    }

    let listed_invitations =
        passwords_gateway_data(client.invitation_list_for_vault(&vault_id).await)
            .await?
            .data;
    let mut recipient_emails = HashMap::new();
    let mut invitations = Vec::with_capacity(listed_invitations.len());
    for invitation in listed_invitations {
        let email = decrypt_vault_invitation_email(
            &old_vault_key,
            vault_id.as_bytes(),
            invitation.invitation_id.as_bytes(),
            &decode_passwords_b64_field(
                "invitee_email_ciphertext",
                &invitation.invitee_email_ciphertext,
            )?,
        )
        .map_err(|_| {
            McpError::invalid_request("Could not decrypt invitation email for rotation", None)
        })?;
        if let Some(recipient_identity_id) = invitation
            .recipient_identity_id
            .or(invitation.redeemed_by_identity)
        {
            recipient_emails
                .entry(recipient_identity_id)
                .or_insert_with(|| email.clone());
        }
        invitations.push(seren::RotationInvitationDto {
            invitation_id: invitation.invitation_id,
            invitee_email_ciphertext: BASE64.encode(encrypt_vault_invitation_email(
                &new_vault_key,
                vault_id.as_bytes(),
                invitation.invitation_id.as_bytes(),
                &email,
            )),
        });
    }

    let active_foreign_memberships = sync
        .foreign_memberships
        .iter()
        .filter(|membership| membership.vault_id == vault_id && membership.revoked_at.is_none());
    let mut foreign_memberships = Vec::new();
    for membership in active_foreign_memberships {
        let email = recipient_emails
            .get(&membership.recipient_identity_id)
            .ok_or_else(|| {
                McpError::invalid_request(
                    "Foreign recipient email is not available for rotation",
                    None,
                )
            })?;
        let verified = passwords_gateway_data(
            client
                .share_recipient_lookup(&seren::ShareRecipientLookupRequest {
                    email: email.clone(),
                })
                .await,
        )
        .await?
        .data;
        let verified_public_key = verified.recipient_kem_public_key.as_deref();
        if !verified.available
            || verified.recipient_organization_id != Some(membership.recipient_organization_id)
            || verified.recipient_user_id != Some(membership.recipient_user_id)
            || verified.recipient_identity_id != Some(membership.recipient_identity_id)
            || verified_public_key != Some(membership.recipient_kem_public_key.as_str())
        {
            return Err(McpError::invalid_request(
                "Foreign recipient public key no longer matches the verified email",
                None,
            ));
        }
        let recipient_public = decode_kem_public_key_field(
            "recipient_kem_public_key",
            verified_public_key.ok_or_else(|| {
                McpError::invalid_request("Foreign recipient public key is not available", None)
            })?,
        )?;
        let wrapped = wrap_vault_key_for_identity(&new_vault_key, &recipient_public);
        foreign_memberships.push(seren::RotationForeignMembershipDto {
            access_level: membership.access_level,
            granted_signature: membership_grant_signature(
                signing_private,
                vault_id,
                membership.recipient_identity_id,
                membership.access_level,
                &wrapped,
            ),
            recipient_identity_id: membership.recipient_identity_id,
            recipient_organization_id: membership.recipient_organization_id,
            recipient_user_id: membership.recipient_user_id,
            wrapped_vault_key: BASE64.encode(wrapped),
        });
    }

    let mut items = Vec::new();
    let mut attachments = Vec::new();
    for state in [
        seren::ListStateParam::Active,
        seren::ListStateParam::Trashed,
    ] {
        let summaries =
            passwords_gateway_data(client.item_list(&vault_id, Some(state), None, None).await)
                .await?
                .data;
        for summary in summaries {
            let item = passwords_gateway_data(client.item_get(&vault_id, &summary.item_id).await)
                .await?
                .data;
            let item_id = item.item_id;
            let item_id_bytes = item_id.as_bytes();
            let title = decrypt_title(
                &old_vault_key,
                item_id_bytes,
                &decode_passwords_b64_field("title_ciphertext", &item.title_ciphertext)?,
            )
            .map_err(|_| McpError::invalid_request("Could not decrypt item title", None))?;
            let tags_ciphertext = item
                .tags_ciphertext
                .as_deref()
                .map(|tags| {
                    let tags = decrypt_tags(
                        &old_vault_key,
                        item_id_bytes,
                        &decode_passwords_b64_field("tags_ciphertext", tags)?,
                    )
                    .map_err(|_| McpError::invalid_request("Could not decrypt item tags", None))?;
                    encrypt_tags(&new_vault_key, item_id_bytes, &tags)
                        .map(|ciphertext| BASE64.encode(ciphertext))
                        .map_err(|_| McpError::internal_error("Could not encrypt item tags", None))
                })
                .transpose()?;
            let metadata_json = decrypt_metadata_json(
                &old_vault_key,
                item_id_bytes,
                &decode_passwords_b64_field("metadata_ciphertext", &item.metadata_ciphertext)?,
            )
            .map_err(|_| McpError::invalid_request("Could not decrypt item metadata", None))?;
            let content_key = unwrap_item_content_key(
                &old_vault_key,
                item_id_bytes,
                &decode_passwords_b64_field("content_key_wrap", &item.content_key_wrap)?,
            )
            .map_err(|_| McpError::invalid_request("Could not unwrap item content key", None))?;
            items.push(seren::RotationItemDto {
                content_key_wrap: BASE64.encode(wrap_item_content_key(
                    &new_vault_key,
                    item_id_bytes,
                    &content_key,
                )),
                item_id,
                metadata_ciphertext: BASE64.encode(encrypt_metadata_json(
                    &new_vault_key,
                    item_id_bytes,
                    &metadata_json,
                )),
                tags_ciphertext,
                title_blind_index: item.title_blind_index,
                title_ciphertext: BASE64.encode(encrypt_title(
                    &new_vault_key,
                    item_id_bytes,
                    &title,
                )),
            });

            let listed_attachments =
                passwords_gateway_data(client.attachment_list(&vault_id, &item_id).await)
                    .await?
                    .data;
            for attachment in listed_attachments {
                attachments.push(rewrap_attachment_for_rotation(
                    &old_vault_key,
                    &new_vault_key,
                    item_id,
                    &attachment,
                )?);
            }
        }
    }

    let vault_name = decrypt_vault_name(
        &old_vault_key,
        vault_id.as_bytes(),
        &decode_passwords_b64_field("name_ciphertext", &vault.name_ciphertext)?,
    )
    .map_err(|_| McpError::invalid_request("Could not decrypt vault name", None))?;
    let vault_description_ciphertext = vault
        .description_ciphertext
        .as_deref()
        .map(|description| -> Result<String, McpError> {
            let description = decrypt_vault_description(
                &old_vault_key,
                vault_id.as_bytes(),
                &decode_passwords_b64_field("description_ciphertext", description)?,
            )
            .map_err(|_| McpError::invalid_request("Could not decrypt vault description", None))?;
            Ok(BASE64.encode(encrypt_vault_description(
                &new_vault_key,
                vault_id.as_bytes(),
                &description,
            )))
        })
        .transpose()?;

    Ok(seren::RotationCompleteRequest {
        attachments,
        foreign_memberships,
        invitations,
        items,
        memberships,
        rotation_token,
        vault_description_ciphertext,
        vault_name_ciphertext: BASE64.encode(encrypt_vault_name(
            &new_vault_key,
            vault_id.as_bytes(),
            &vault_name,
        )),
    })
}

fn decrypt_attachment_metadata(
    vault_key: &VaultKey,
    item_id: Uuid,
    attachment: &seren::AttachmentView,
) -> Result<DecryptedAttachmentMetadata, McpError> {
    decrypt_attachment_metadata_fields(
        vault_key,
        item_id,
        AttachmentMetadataFields {
            attachment_id: attachment.attachment_id,
            filename_ciphertext: &attachment.filename_ciphertext,
            content_type_ciphertext: &attachment.content_type_ciphertext,
            response_item_id: attachment.item_id,
            size_bytes: attachment.size_bytes,
            created_at: attachment.created_at,
        },
    )
}

fn decrypt_attachment_metadata_with_blob(
    vault_key: &VaultKey,
    item_id: Uuid,
    attachment: &seren::AttachmentWithBlobView,
) -> Result<DecryptedAttachmentMetadata, McpError> {
    decrypt_attachment_metadata_fields(
        vault_key,
        item_id,
        AttachmentMetadataFields {
            attachment_id: attachment.attachment_id,
            filename_ciphertext: &attachment.filename_ciphertext,
            content_type_ciphertext: &attachment.content_type_ciphertext,
            response_item_id: attachment.item_id,
            size_bytes: attachment.size_bytes,
            created_at: attachment.created_at,
        },
    )
}

fn decrypt_attachment_metadata_fields(
    vault_key: &VaultKey,
    item_id: Uuid,
    fields: AttachmentMetadataFields<'_>,
) -> Result<DecryptedAttachmentMetadata, McpError> {
    let item_id_bytes = item_id.as_bytes();
    let attachment_id_bytes = fields.attachment_id.as_bytes();
    let filename = decrypt_filename(
        vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field("filename_ciphertext", fields.filename_ciphertext)?,
    )
    .map_err(|_| McpError::invalid_request("Could not decrypt attachment filename", None))?;
    let content_type = decrypt_content_type(
        vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field("content_type_ciphertext", fields.content_type_ciphertext)?,
    )
    .map_err(|_| McpError::invalid_request("Could not decrypt attachment content type", None))?;

    Ok(DecryptedAttachmentMetadata {
        attachment_id: fields.attachment_id,
        item_id: fields.response_item_id,
        filename,
        content_type: (!content_type.is_empty()).then_some(content_type),
        size_bytes: fields.size_bytes,
        created_at: fields.created_at,
    })
}

fn decrypt_attachment_blob(
    vault_key: &VaultKey,
    item_id: Uuid,
    attachment: &seren::AttachmentWithBlobView,
) -> Result<Zeroizing<Vec<u8>>, McpError> {
    let attachment_id = attachment.attachment_id;
    let item_id_bytes = item_id.as_bytes();
    let attachment_id_bytes = attachment_id.as_bytes();
    let content_key = unwrap_attachment_key(
        vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field("wrapped_content_key", &attachment.wrapped_content_key)?,
    )
    .map_err(|_| McpError::invalid_request("Could not unwrap attachment content key", None))?;
    Ok(Zeroizing::new(
        decrypt_blob(
            &content_key,
            item_id_bytes,
            attachment_id_bytes,
            &decode_passwords_b64_field("blob", &attachment.blob)?,
        )
        .map_err(|_| McpError::invalid_request("Could not decrypt attachment blob", None))?,
    ))
}

fn prepare_passwords_import_item_content(
    content: serde_json::Value,
    attachments: Vec<PasswordsImportAttachment>,
) -> (serde_json::Value, Vec<PasswordsPreparedImportAttachment>) {
    let mut id_map = HashMap::new();
    let attachments = attachments
        .into_iter()
        .map(|attachment| {
            let target_id = Uuid::new_v4();
            if let Some(source_id) = attachment.attachment_id {
                id_map.insert(source_id.to_string(), target_id.to_string());
            }
            PasswordsPreparedImportAttachment {
                attachment_id: target_id,
                filename: attachment.filename,
                content_type: attachment.content_type,
                size_bytes: attachment.size_bytes,
                content_base64: attachment.content_base64,
            }
        })
        .collect();
    (rewrite_attachment_references(content, &id_map), attachments)
}

fn metadata_bool(metadata: Option<&serde_json::Value>, field: &str) -> bool {
    metadata
        .and_then(|value| value.get(field))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn item_content_kind(content: &ItemContent) -> &'static str {
    match content {
        ItemContent::Login(_) => "login",
        ItemContent::SecureNote(_) => "secure_note",
        ItemContent::ApiCredential(_) => "api_credential",
        ItemContent::Identity(_) => "identity",
        ItemContent::Card(_) => "card",
        ItemContent::SshKey(_) => "ssh_key",
        ItemContent::Document(_) => "document",
        ItemContent::BankAccount(_) => "bank_account",
        ItemContent::Passport(_) => "passport",
        ItemContent::DriverLicense(_) => "driver_license",
        ItemContent::CryptoWallet(_) => "crypto_wallet",
        ItemContent::Server(_) => "server",
        ItemContent::Database(_) => "database",
    }
}

async fn restore_imported_item_favorite(
    client: &seren::Client,
    vault: &seren_secrets_resolver::vault::DecryptedVault,
    item_id: Uuid,
    item_kind: &str,
    sensitive: bool,
) -> Result<(), McpError> {
    let record = passwords_gateway_data(client.item_get(&vault.vault_id, &item_id).await)
        .await?
        .data;
    let metadata_json = format!(
        r#"{{"item_kind":"{item_kind}","favorite":true,"sensitive":{sensitive},"reprompt":false}}"#
    );
    let request = seren::UpdateItemRequest {
        content_ciphertext: record.content_ciphertext,
        content_key_wrap: record.content_key_wrap,
        metadata_ciphertext: BASE64.encode(encrypt_metadata_json(
            &vault.key,
            item_id.as_bytes(),
            &metadata_json,
        )),
        sensitive,
        tags_ciphertext: record.tags_ciphertext,
        title_blind_index: record.title_blind_index,
        title_ciphertext: record.title_ciphertext,
        wrapping_key_version: Some(vault.key_version),
    };
    passwords_gateway_data(
        client
            .item_update(&vault.vault_id, &item_id, None, &request)
            .await,
    )
    .await?;
    Ok(())
}

async fn cleanup_imported_item(
    client: &seren_secrets_resolver::VaultClient,
    vault_id: Uuid,
    item_id: Uuid,
) {
    // A second delete removes an already-trashed item, keeping failed imports
    // out of the trash.
    let _ = client.delete_item(vault_id, item_id).await;
    let _ = client.delete_item(vault_id, item_id).await;
}

fn rewrite_attachment_references(
    value: serde_json::Value,
    id_map: &HashMap<String, String>,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(value) => {
            serde_json::Value::String(rewrite_attachment_string(value, id_map))
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(|value| rewrite_attachment_references(value, id_map))
                .collect(),
        ),
        serde_json::Value::Object(values) => serde_json::Value::Object(
            values
                .into_iter()
                .map(|(key, value)| (key, rewrite_attachment_references(value, id_map)))
                .collect(),
        ),
        value => value,
    }
}

fn rewrite_attachment_string(value: String, id_map: &HashMap<String, String>) -> String {
    let mut rewritten = value;
    for (source_id, target_id) in id_map {
        rewritten = rewritten.replace(
            &format!("{ATTACHMENT_URI_SCHEME}{source_id}"),
            &format!("{ATTACHMENT_URI_SCHEME}{target_id}"),
        );
    }
    rewritten
}

async fn upload_plaintext_attachment(
    client: &seren::Client,
    vault: &seren_secrets_resolver::vault::DecryptedVault,
    item_id: Uuid,
    attachment_id: Option<Uuid>,
    filename: &str,
    content_type: Option<&str>,
    plaintext: &[u8],
) -> Result<DecryptedAttachmentMetadata, McpError> {
    let attachment_id = attachment_id.unwrap_or_else(Uuid::new_v4);
    let request = build_attachment_create_request(
        &vault.key,
        item_id,
        attachment_id,
        filename,
        content_type,
        plaintext,
    )?;
    let created = passwords_gateway_data(
        client
            .attachment_create(&vault.vault_id, &item_id, None, &request)
            .await,
    )
    .await?
    .data;
    decrypt_attachment_metadata_fields(
        &vault.key,
        item_id,
        AttachmentMetadataFields {
            attachment_id: created.attachment_id,
            filename_ciphertext: &created.filename_ciphertext,
            content_type_ciphertext: &created.content_type_ciphertext,
            response_item_id: created.item_id,
            size_bytes: created.size_bytes,
            created_at: created.created_at,
        },
    )
}

fn build_attachment_create_request(
    vault_key: &VaultKey,
    item_id: Uuid,
    attachment_id: Uuid,
    filename: &str,
    content_type: Option<&str>,
    plaintext: &[u8],
) -> Result<seren::CreateAttachmentRequest, McpError> {
    seren_secrets_resolver::vault::attachments::validate_upload(
        plaintext.len(),
        filename.len(),
        content_type.map(str::len),
        0,
    )
    .map_err(|_| {
        McpError::invalid_request("Invalid attachment filename, content type, or size", None)
    })?;
    let attachment_key = generate_attachment_key();
    let item_id_bytes = item_id.as_bytes();
    let attachment_id_bytes = attachment_id.as_bytes();
    let encrypted_blob = encrypt_blob(
        &attachment_key,
        item_id_bytes,
        attachment_id_bytes,
        plaintext,
    );
    if encrypted_blob.len() > MAX_ATTACHMENT_CIPHERTEXT_BYTES {
        return Err(McpError::invalid_request(
            "Encrypted attachment exceeds the 100 MiB upload limit",
            None,
        ));
    }
    Ok(seren::CreateAttachmentRequest {
        attachment_id,
        blob: BASE64.encode(encrypted_blob),
        content_type_ciphertext: BASE64.encode(encrypt_content_type(
            vault_key,
            item_id_bytes,
            attachment_id_bytes,
            content_type.unwrap_or(""),
        )),
        digest_ciphertext: Some(BASE64.encode(encrypt_digest(
            &attachment_key,
            item_id_bytes,
            attachment_id_bytes,
            &plaintext_digest(plaintext),
        ))),
        filename_ciphertext: BASE64.encode(encrypt_filename(
            vault_key,
            item_id_bytes,
            attachment_id_bytes,
            filename,
        )),
        wrapped_content_key: BASE64.encode(wrap_attachment_key(
            vault_key,
            item_id_bytes,
            attachment_id_bytes,
            &attachment_key,
        )),
    })
}

fn rewrap_attachment_for_rotation(
    old_vault_key: &VaultKey,
    new_vault_key: &VaultKey,
    item_id: Uuid,
    attachment: &seren::AttachmentView,
) -> Result<seren::RotationAttachmentDto, McpError> {
    let attachment_id = attachment.attachment_id;
    let item_id_bytes = item_id.as_bytes();
    let attachment_id_bytes = attachment_id.as_bytes();
    let filename = decrypt_filename(
        old_vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field("filename_ciphertext", &attachment.filename_ciphertext)?,
    )
    .map_err(|_| McpError::invalid_request("Could not decrypt attachment filename", None))?;
    let content_type = decrypt_content_type(
        old_vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field(
            "content_type_ciphertext",
            &attachment.content_type_ciphertext,
        )?,
    )
    .map_err(|_| McpError::invalid_request("Could not decrypt attachment content type", None))?;
    let attachment_key = unwrap_attachment_key(
        old_vault_key,
        item_id_bytes,
        attachment_id_bytes,
        &decode_passwords_b64_field("wrapped_content_key", &attachment.wrapped_content_key)?,
    )
    .map_err(|_| McpError::invalid_request("Could not unwrap attachment content key", None))?;

    Ok(seren::RotationAttachmentDto {
        attachment_id,
        content_type_ciphertext: BASE64.encode(encrypt_content_type(
            new_vault_key,
            item_id_bytes,
            attachment_id_bytes,
            &content_type,
        )),
        filename_ciphertext: BASE64.encode(encrypt_filename(
            new_vault_key,
            item_id_bytes,
            attachment_id_bytes,
            &filename,
        )),
        wrapped_content_key: BASE64.encode(wrap_attachment_key(
            new_vault_key,
            item_id_bytes,
            attachment_id_bytes,
            &attachment_key,
        )),
    })
}

fn parse_timestamp_param(
    name: &str,
    value: Option<&str>,
) -> Result<Option<jiff::Timestamp>, McpError> {
    value
        .map(|raw| {
            raw.parse::<jiff::Timestamp>().map_err(|_| {
                McpError::invalid_params(format!("{name} must be an RFC3339 timestamp"), None)
            })
        })
        .transpose()
}

/// Map a textual API credential kind to the protocol enum, mirroring the CLI.
fn api_credential_kind(raw: &str) -> Result<ApiCredentialKind, McpError> {
    match raw.to_ascii_lowercase().as_str() {
        "api_key" | "api-key" | "key" => Ok(ApiCredentialKind::ApiKey),
        "oauth2_token" | "oauth2-token" | "oauth2" => Ok(ApiCredentialKind::Oauth2Token),
        "basic" => Ok(ApiCredentialKind::Basic),
        "mtls" => Ok(ApiCredentialKind::Mtls),
        "aws_sig_v4" | "aws-sig-v4" | "aws" => Ok(ApiCredentialKind::AwsSigV4),
        "gcp_service_account" | "gcp-service-account" | "gcp" => {
            Ok(ApiCredentialKind::GcpServiceAccount)
        }
        other => Err(McpError::invalid_request(
            format!("unsupported api credential kind: {other}"),
            None,
        )),
    }
}

/// Select the target vault, mirroring the CLI `select_vault` semantics:
/// match by id when given, otherwise default to the sole vault and error when
/// the choice is ambiguous.
async fn select_vault(
    client: &seren_secrets_resolver::VaultClient,
    vault_id: Option<Uuid>,
    next_step: &str,
) -> Result<seren_secrets_resolver::vault::DecryptedVault, McpError> {
    let mut vaults = client.list_vaults().await.map_err(vault_err)?;
    match vault_id {
        Some(id) => vaults
            .into_iter()
            .find(|vault| vault.vault_id == id)
            .ok_or_else(|| {
                McpError::invalid_request(
                    format!("vault {id} is not available to this account"),
                    None,
                )
            }),
        None => {
            if vaults.is_empty() {
                return Err(McpError::invalid_request(
                    format!("no password vault is accessible to this account; {next_step}"),
                    Some(serde_json::json!({"accessible_vaults": 0, "next_step": next_step})),
                ));
            }
            if vaults.len() > 1 {
                let candidates: Vec<_> = vaults
                    .iter()
                    .map(
                        |vault| serde_json::json!({"vault_id": vault.vault_id, "name": vault.name}),
                    )
                    .collect();
                return Err(McpError::invalid_request(
                    "multiple vaults found; pass vault_id",
                    Some(serde_json::json!({"vaults": candidates})),
                ));
            }
            vaults
                .pop()
                .ok_or_else(|| McpError::invalid_request("no password vaults found", None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_requires_distinct_vaults() {
        let source = Uuid::new_v4();
        let target = Uuid::new_v4();

        assert!(ensure_distinct_transfer_vaults(source, target).is_ok());
        assert!(ensure_distinct_transfer_vaults(source, source).is_err());
    }

    #[test]
    fn membership_grant_signature_uses_canonical_access_bytes() {
        let signing_private = IdentitySigningPrivateKey::from_slice(&[7; 32]).unwrap();
        let signing_public = IdentitySigningKeypair::from_private(signing_private.clone()).public;
        let vault_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let identity_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let wrapped_vault_key = [3, 4, 5, 6];

        for (access_level, access_level_byte) in [
            (
                seren::AccessLevel::Read,
                seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_READ,
            ),
            (
                seren::AccessLevel::Write,
                seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_WRITE,
            ),
            (
                seren::AccessLevel::Admin,
                seren_secrets_crypto::protocol::membership_grant::ACCESS_LEVEL_ADMIN,
            ),
        ] {
            let signature = membership_grant_signature(
                &signing_private,
                vault_id,
                identity_id,
                access_level,
                &wrapped_vault_key,
            );
            let signature = BASE64.decode(signature).unwrap();
            let mut payload = b"seren-secrets/membership-grant".to_vec();
            payload.extend_from_slice(vault_id.as_bytes());
            payload.extend_from_slice(identity_id.as_bytes());
            payload.push(access_level_byte);
            payload.extend_from_slice(&wrapped_vault_key);

            seren_secrets_crypto::signing::verify(&signing_public, &payload, &signature).unwrap();
        }
    }

    #[test]
    fn build_approval_wrapped_key_rewraps_vault_key_to_requester() {
        use seren_secrets_crypto::protocol::vault::generate_vault_key;

        let approver = IdentityKemKeypair::generate();
        let requester = IdentityKemKeypair::generate();
        let vault_key = generate_vault_key();
        let context = seren::ApproveContext {
            approver_wrapped_vault_key: BASE64
                .encode(wrap_vault_key_for_identity(&vault_key, &approver.public)),
            content_key_wrap: None,
            item_id: None,
            requester_kem_public_key: BASE64.encode(requester.public.as_bytes()),
            target_kind: seren::ApprovalTargetKind::Vault,
            vault_id: Uuid::new_v4(),
        };

        let rewrapped = build_approval_wrapped_key(&approver.private, &context).unwrap();

        // Only the requester's private key recovers the vault key; the approver's
        // key material never leaves the host.
        let recovered = unwrap_vault_key(&requester.private, &rewrapped).unwrap();
        assert_eq!(recovered.as_bytes(), vault_key.as_bytes());
    }

    #[test]
    fn build_approval_wrapped_key_rewraps_item_content_key_to_requester() {
        use seren_secrets_crypto::protocol::item::{
            generate_item_content_key, wrap_item_content_key,
        };
        use seren_secrets_crypto::protocol::vault::generate_vault_key;

        let approver = IdentityKemKeypair::generate();
        let requester = IdentityKemKeypair::generate();
        let vault_key = generate_vault_key();
        let item_id = Uuid::new_v4();
        let content_key = generate_item_content_key();
        let context = seren::ApproveContext {
            approver_wrapped_vault_key: BASE64
                .encode(wrap_vault_key_for_identity(&vault_key, &approver.public)),
            content_key_wrap: Some(BASE64.encode(wrap_item_content_key(
                &vault_key,
                item_id.as_bytes(),
                &content_key,
            ))),
            item_id: Some(item_id),
            requester_kem_public_key: BASE64.encode(requester.public.as_bytes()),
            target_kind: seren::ApprovalTargetKind::Item,
            vault_id: Uuid::new_v4(),
        };

        let rewrapped = build_approval_wrapped_key(&approver.private, &context).unwrap();

        let recovered = seren_secrets_crypto::kem::unseal(&requester.private, &rewrapped).unwrap();
        assert_eq!(recovered.as_slice(), &content_key.as_bytes()[..]);
    }

    #[test]
    fn copy_approvals_are_left_to_seren_passwords() {
        use seren_secrets_crypto::protocol::vault::generate_vault_key;

        let approver = IdentityKemKeypair::generate();
        let requester = IdentityKemKeypair::generate();
        let context = seren::ApproveContext {
            approver_wrapped_vault_key: BASE64.encode(wrap_vault_key_for_identity(
                &generate_vault_key(),
                &approver.public,
            )),
            content_key_wrap: None,
            item_id: None,
            requester_kem_public_key: BASE64.encode(requester.public.as_bytes()),
            target_kind: seren::ApprovalTargetKind::Copy,
            vault_id: Uuid::new_v4(),
        };

        let error = build_approval_wrapped_key(&approver.private, &context).unwrap_err();
        assert!(error.message.contains("Seren Passwords"), "{error:?}");
    }

    #[test]
    fn rewrap_attachment_for_rotation_preserves_decryptability_under_new_key() {
        use seren_secrets_crypto::protocol::vault::generate_vault_key;

        let old_vault_key = generate_vault_key();
        let new_vault_key = generate_vault_key();
        let item_id = Uuid::new_v4();
        let attachment_id = Uuid::new_v4();
        let attachment_key = generate_attachment_key();
        let plaintext = b"attachment-bytes".to_vec();
        // The blob stays encrypted under the unchanged attachment key across
        // rotation; only the wrapped key + metadata are re-encrypted.
        let blob = encrypt_blob(
            &attachment_key,
            item_id.as_bytes(),
            attachment_id.as_bytes(),
            &plaintext,
        );

        let created_at: jiff::Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
        let view = seren::AttachmentView {
            attachment_id,
            content_type_ciphertext: BASE64.encode(encrypt_content_type(
                &old_vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                "text/plain",
            )),
            created_at,
            digest_ciphertext: None,
            filename_ciphertext: BASE64.encode(encrypt_filename(
                &old_vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                "secret.txt",
            )),
            item_id,
            size_bytes: blob.len() as i64,
            wrapped_content_key: BASE64.encode(wrap_attachment_key(
                &old_vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &attachment_key,
            )),
        };

        let dto =
            rewrap_attachment_for_rotation(&old_vault_key, &new_vault_key, item_id, &view).unwrap();

        assert_eq!(
            decrypt_filename(
                &new_vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &BASE64.decode(dto.filename_ciphertext).unwrap(),
            )
            .unwrap(),
            "secret.txt"
        );
        assert_eq!(
            decrypt_content_type(
                &new_vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &BASE64.decode(dto.content_type_ciphertext).unwrap(),
            )
            .unwrap(),
            "text/plain"
        );
        let recovered_key = unwrap_attachment_key(
            &new_vault_key,
            item_id.as_bytes(),
            attachment_id.as_bytes(),
            &BASE64.decode(dto.wrapped_content_key).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decrypt_blob(
                &recovered_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &blob,
            )
            .unwrap(),
            plaintext
        );
    }

    fn empty_attachment_response(
        content_type: Option<&str>,
    ) -> (super::VaultKey, Uuid, seren::AttachmentWithBlobView) {
        let key = seren_secrets_crypto::protocol::vault::generate_vault_key();
        let item_id = Uuid::new_v4();
        let request = super::build_attachment_create_request(
            &key,
            item_id,
            Uuid::new_v4(),
            "empty.txt",
            content_type,
            b"",
        )
        .unwrap();
        let size = BASE64.decode(&request.blob).unwrap().len();
        assert_eq!(
            size,
            seren_secrets_resolver::vault::attachments::ENVELOPE_BYTES
        );
        let mut response = serde_json::to_value(request).unwrap();
        response["item_id"] = serde_json::json!(item_id);
        response["created_at"] = serde_json::json!("2030-01-01T00:00:00Z");
        response["size_bytes"] = serde_json::json!(size);
        (key, item_id, serde_json::from_value(response).unwrap())
    }

    #[test]
    fn empty_attachments_preserve_optional_content_type_through_reads_and_rotation() {
        for content_type in [None, Some("text/plain")] {
            let (key, item_id, response) = empty_attachment_response(content_type);
            let metadata =
                super::decrypt_attachment_metadata_with_blob(&key, item_id, &response).unwrap();
            assert_eq!(metadata.content_type.as_deref(), content_type);
            assert!(
                super::decrypt_attachment_blob(&key, item_id, &response)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                serde_json::to_value(&metadata).unwrap()["content_type"],
                serde_json::json!(content_type)
            );
            let record: seren::AttachmentView =
                serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
            let listed = super::decrypt_attachment_metadata(&key, item_id, &record).unwrap();
            assert_eq!(listed.content_type.as_deref(), content_type);

            let new_key = seren_secrets_crypto::protocol::vault::generate_vault_key();
            let rotated =
                super::rewrap_attachment_for_rotation(&key, &new_key, item_id, &record).unwrap();
            let mut rotated_response = serde_json::to_value(&response).unwrap();
            rotated_response["content_type_ciphertext"] =
                serde_json::json!(rotated.content_type_ciphertext);
            rotated_response["filename_ciphertext"] =
                serde_json::json!(rotated.filename_ciphertext);
            rotated_response["wrapped_content_key"] =
                serde_json::json!(rotated.wrapped_content_key);
            let rotated_response = serde_json::from_value(rotated_response).unwrap();
            let metadata =
                super::decrypt_attachment_metadata_with_blob(&new_key, item_id, &rotated_response)
                    .unwrap();
            assert_eq!(metadata.content_type.as_deref(), content_type);
            assert!(
                super::decrypt_attachment_blob(&new_key, item_id, &rotated_response)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn empty_attachments_reject_tampering_and_wrong_ids() {
        let (key, item_id, mut response) = empty_attachment_response(None);
        let mut blob = BASE64.decode(&response.blob).unwrap();
        *blob.last_mut().unwrap() ^= 1;
        response.blob = BASE64.encode(blob);
        assert!(super::decrypt_attachment_blob(&key, item_id, &response).is_err());

        let (key, item_id, mut response) = empty_attachment_response(None);
        let mut content_type = BASE64.decode(&response.content_type_ciphertext).unwrap();
        *content_type.last_mut().unwrap() ^= 1;
        response.content_type_ciphertext = BASE64.encode(content_type);
        assert!(super::decrypt_attachment_metadata_with_blob(&key, item_id, &response).is_err());

        let (key, item_id, mut response) = empty_attachment_response(None);
        assert!(super::decrypt_attachment_blob(&key, Uuid::new_v4(), &response).is_err());
        assert!(
            super::decrypt_attachment_metadata_with_blob(&key, Uuid::new_v4(), &response).is_err()
        );
        response.attachment_id = Uuid::new_v4();
        assert!(super::decrypt_attachment_blob(&key, item_id, &response).is_err());
        assert!(super::decrypt_attachment_metadata_with_blob(&key, item_id, &response).is_err());
    }

    #[test]
    fn attachment_requests_reject_present_empty_and_oversized_metadata() {
        let key = seren_secrets_crypto::protocol::vault::generate_vault_key();
        let item_id = Uuid::new_v4();
        let attachment_id = Uuid::new_v4();
        assert!(
            super::build_attachment_create_request(
                &key,
                item_id,
                attachment_id,
                "empty.txt",
                Some(""),
                b"",
            )
            .is_err()
        );
        assert!(
            super::build_attachment_create_request(&key, item_id, attachment_id, "", None, b"",)
                .is_err()
        );
        let metadata_limit = seren_secrets_resolver::vault::attachments::MAX_METADATA_BYTES
            - seren_secrets_resolver::vault::attachments::ENVELOPE_BYTES;
        let oversized = "a".repeat(metadata_limit + 1);
        assert!(
            super::build_attachment_create_request(
                &key,
                item_id,
                attachment_id,
                &oversized,
                None,
                b"",
            )
            .is_err()
        );
        assert!(
            super::build_attachment_create_request(
                &key,
                item_id,
                attachment_id,
                "empty.txt",
                Some(&oversized),
                b"",
            )
            .is_err()
        );
    }

    #[test]
    fn attachment_import_preserves_absent_and_present_content_type() {
        for content_type in [serde_json::Value::Null, serde_json::json!("text/plain")] {
            let expected = content_type.as_str().map(str::to_owned);
            let value = serde_json::json!({
                "filename": "empty.txt",
                "content_type": content_type,
                "size_bytes": 0,
                "content_base64": ""
            });
            let attachment: super::PasswordsImportAttachment =
                serde_json::from_value(value).unwrap();
            assert_eq!(attachment.content_type, expected);
            assert_eq!(
                serde_json::to_value(&attachment).unwrap()["content_type"],
                serde_json::json!(expected)
            );
            let (_, prepared) = super::prepare_passwords_import_item_content(
                serde_json::json!({"type": "document"}),
                vec![attachment],
            );
            assert_eq!(prepared[0].content_type, expected);
            assert_eq!(prepared[0].size_bytes, 0);
            assert!(prepared[0].content_base64.is_empty());
        }
        let attachment: super::PasswordsImportAttachment =
            serde_json::from_value(serde_json::json!({
                "filename": "empty.txt", "size_bytes": 0, "content_base64": ""
            }))
            .unwrap();
        assert_eq!(attachment.content_type, None);
    }

    #[test]
    fn attachment_create_request_preserves_supplied_attachment_id() {
        use seren_secrets_crypto::protocol::vault::generate_vault_key;

        let vault_key = generate_vault_key();
        let item_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let attachment_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let plaintext = b"linked-document-bytes";

        let request = build_attachment_create_request(
            &vault_key,
            item_id,
            attachment_id,
            "document.pdf",
            Some("application/pdf"),
            plaintext,
        )
        .unwrap();

        assert_eq!(request.attachment_id, attachment_id);
        assert_eq!(
            decrypt_filename(
                &vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &BASE64.decode(&request.filename_ciphertext).unwrap(),
            )
            .unwrap(),
            "document.pdf"
        );
        assert_eq!(
            decrypt_content_type(
                &vault_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &BASE64.decode(&request.content_type_ciphertext).unwrap(),
            )
            .unwrap(),
            "application/pdf"
        );
        let recovered_key = unwrap_attachment_key(
            &vault_key,
            item_id.as_bytes(),
            attachment_id.as_bytes(),
            &BASE64.decode(&request.wrapped_content_key).unwrap(),
        )
        .unwrap();
        let digest = BASE64.decode(request.digest_ciphertext.unwrap()).unwrap();
        assert_eq!(
            seren_secrets_crypto::protocol::attachment::decrypt_digest(
                &recovered_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &digest,
            )
            .unwrap(),
            super::plaintext_digest(plaintext)
        );
        assert_eq!(
            decrypt_blob(
                &recovered_key,
                item_id.as_bytes(),
                attachment_id.as_bytes(),
                &BASE64.decode(&request.blob).unwrap(),
            )
            .unwrap(),
            plaintext
        );
    }

    #[test]
    fn passwords_consent_url_requires_https_except_loopback() {
        temp_env::with_var_unset(PASSWORDS_URL_ENV, || {
            let url = hosted_passwords_consent_url("opaque-capability").unwrap();
            // Pin the literal key. Using the producer constant here would
            // let a rename of GRANT_CAPABILITY_FRAGMENT_KEY pass this test.
            assert_eq!(
                url,
                format!("{DEFAULT_SEREN_PASSWORDS_URL}/grant#capability=opaque-capability")
            );
            assert!(!url.contains("#consent="));
            assert!(!url.contains("?request="));
            assert!(!url.contains('?'));

            // Same reserved-character fixture the grant-page parser decodes
            // in seren-passwords-ui participantCapabilityFromFragment.
            assert_eq!(
                hosted_passwords_consent_url("a+b/c").unwrap(),
                format!("{DEFAULT_SEREN_PASSWORDS_URL}/grant#capability=a%2Bb%2Fc")
            );
            assert!(hosted_passwords_consent_url("").is_err());
            let missing = hosted_passwords_missing_capability_error();
            assert!(missing.message.contains("force=true"));
            assert!(!missing.message.contains('#'));
            assert!(!missing.message.contains("capability="));
        });

        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("https://passwords.example.com/"),
            || {
                assert_eq!(
                    hosted_seren_passwords_url().unwrap(),
                    "https://passwords.example.com"
                );
            },
        );
        temp_env::with_var(PASSWORDS_URL_ENV, Some("http://127.0.0.1:5173"), || {
            assert_eq!(
                hosted_seren_passwords_url().unwrap(),
                "http://127.0.0.1:5173"
            );
        });
        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("http://passwords.example.com"),
            || {
                assert!(hosted_seren_passwords_url().is_err());
            },
        );
        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("https://passwords.example.com/?x=1"),
            || {
                assert!(hosted_seren_passwords_url().is_err());
            },
        );
    }

    #[test]
    fn hosted_action_url_preserves_query_parameters() {
        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("https://passwords.example.com"),
            || {
                let vault_id = Uuid::nil();
                let url = hosted_passwords_vault_action_url(
                    vault_id,
                    "export",
                    &[("exclude_attachments", "true".to_string())],
                )
                .unwrap();

                assert_eq!(
                    url,
                    format!(
                        "https://passwords.example.com/vault/{vault_id}?action=export&exclude_attachments=true"
                    )
                );
            },
        );
    }

    #[test]
    fn hosted_membership_handoff_rejects_ui_unsupported_targets() {
        assert_eq!(hosted_membership_handoff_unavailable("user", false), None);
        assert_eq!(hosted_membership_handoff_unavailable("agent", false), None);
        assert_eq!(
            hosted_membership_handoff_unavailable("service", false),
            Some("Hosted membership handoff supports user and agent identities only")
        );
        assert_eq!(
            hosted_membership_handoff_unavailable("user", true),
            Some(
                "Identity already has an active membership; use passwords_membership_update_access"
            )
        );
        assert_eq!(
            hosted_membership_handoff_unavailable("agent", true),
            Some(
                "Identity already has an active membership; use passwords_membership_update_access"
            )
        );
    }

    #[test]
    fn hosted_membership_update_handoff_requires_a_real_access_change() {
        assert_eq!(
            hosted_membership_update_handoff_unavailable(
                "user",
                Some(seren::AccessLevel::Read),
                seren::AccessLevel::Write,
            ),
            None
        );
        assert_eq!(
            hosted_membership_update_handoff_unavailable(
                "agent",
                Some(seren::AccessLevel::Admin),
                seren::AccessLevel::Admin,
            ),
            Some("Identity already has the requested access level")
        );
        assert_eq!(
            hosted_membership_update_handoff_unavailable("user", None, seren::AccessLevel::Read,),
            Some("Identity does not have an active membership in this vault")
        );
        assert_eq!(
            hosted_membership_update_handoff_unavailable(
                "service",
                Some(seren::AccessLevel::Read),
                seren::AccessLevel::Write,
            ),
            Some("Hosted membership handoff supports user and agent identities only")
        );
    }

    #[test]
    fn hosted_membership_handoff_url_matches_ui_contract() {
        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("https://passwords.example.com"),
            || {
                let vault_id = Uuid::nil();
                let identity_id = Uuid::from_u128(1);
                let url = hosted_passwords_vault_action_url(
                    vault_id,
                    "grant-membership",
                    &[
                        ("identity_id", identity_id.to_string()),
                        ("access_level", "admin".to_string()),
                    ],
                )
                .unwrap();

                assert_eq!(
                    url,
                    format!(
                        "https://passwords.example.com/vault/{vault_id}?action=grant-membership&identity_id={identity_id}&access_level=admin"
                    )
                );
            },
        );
    }

    #[test]
    fn hosted_membership_update_url_matches_ui_contract() {
        temp_env::with_var(
            PASSWORDS_URL_ENV,
            Some("https://passwords.example.com"),
            || {
                let vault_id = Uuid::nil();
                let identity_id = Uuid::from_u128(1);
                let url = hosted_passwords_vault_action_url(
                    vault_id,
                    "change-membership-access",
                    &[
                        ("identity_id", identity_id.to_string()),
                        ("access_level", "write".to_string()),
                    ],
                )
                .unwrap();

                assert_eq!(
                    url,
                    format!(
                        "https://passwords.example.com/vault/{vault_id}?action=change-membership-access&identity_id={identity_id}&access_level=write"
                    )
                );
            },
        );
    }

    #[test]
    fn hosted_delegation_sdk_types_serialize_as_wire_strings() {
        let timestamp: jiff::Timestamp = "2030-01-01T18:19:00.123456789Z".parse().unwrap();
        let value = serde_json::json!({
            "expires_at": timestamp,
            "status": &seren::DelegationPolicyRequestStatus::Declined,
        });

        assert_eq!(
            value,
            serde_json::json!({
                "expires_at": "2030-01-01T18:19:00.123456789Z",
                "status": "declined",
            })
        );
    }

    #[test]
    fn import_metadata_accepts_supported_plaintext_item_exports() {
        let params = PasswordsVaultImportParams {
            vault_id: Some(Uuid::new_v4()),
            format: Some(PASSWORDS_EXPORT_FORMAT.to_string()),
            version: Some(PASSWORDS_EXPORT_VERSION),
            attachments_included: Some(false),
            attachment_count: Some(0),
            attachment_bytes: Some(0),
            items: vec![PasswordsImportItem {
                title: "Example".to_string(),
                tags: Some(vec!["team".to_string()]),
                sensitive: Some(true),
                favorite: Some(true),
                content: serde_json::json!({
                    "type": "secure_note",
                    "text": "example"
                }),
                attachments: None,
            }],
        };

        validate_passwords_import_metadata(&params).unwrap();
        assert_eq!(params.items[0].favorite, Some(true));

        let params = PasswordsVaultImportParams {
            vault_id: Some(Uuid::new_v4()),
            format: Some(PASSWORDS_EXPORT_FORMAT.to_string()),
            version: Some(PASSWORDS_EXPORT_VERSION),
            attachments_included: Some(true),
            attachment_count: Some(1),
            attachment_bytes: Some(7),
            items: vec![PasswordsImportItem {
                title: "Example".to_string(),
                tags: Some(vec!["team".to_string()]),
                sensitive: Some(true),
                favorite: Some(true),
                content: serde_json::json!({
                    "type": "secure_note",
                    "text": "example"
                }),
                attachments: Some(vec![PasswordsImportAttachment {
                    attachment_id: Some(Uuid::new_v4()),
                    filename: "example.txt".to_string(),
                    content_type: Some("text/plain".to_string()),
                    size_bytes: 7,
                    content_base64: "ZXhhbXBsZQ==".to_string(),
                }]),
            }],
        };

        validate_passwords_import_metadata(&params).unwrap();
        assert_eq!(params.items[0].favorite, Some(true));
    }

    #[test]
    fn import_preparation_remaps_attachment_references() {
        let source_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let content = serde_json::json!({
            "type": "document",
            "attachment_uri": format!("{ATTACHMENT_URI_SCHEME}{source_id}"),
            "doc": {
                "content": [
                    {
                        "attrs": {
                            "src": format!("{ATTACHMENT_URI_SCHEME}{source_id}")
                        }
                    }
                ]
            }
        });
        let (content, attachments) = prepare_passwords_import_item_content(
            content,
            vec![PasswordsImportAttachment {
                attachment_id: Some(source_id),
                filename: "doc.pdf".to_string(),
                content_type: Some("application/pdf".to_string()),
                size_bytes: 7,
                content_base64: "ZXhhbXBsZQ==".to_string(),
            }],
        );

        let target_id = attachments[0].attachment_id;
        assert_ne!(target_id, source_id);
        assert_eq!(
            content["attachment_uri"],
            format!("{ATTACHMENT_URI_SCHEME}{target_id}")
        );
        assert_eq!(
            content["doc"]["content"][0]["attrs"]["src"],
            format!("{ATTACHMENT_URI_SCHEME}{target_id}")
        );
    }

    #[test]
    fn metadata_bool_parses_item_flags() {
        let metadata = serde_json::json!({
            "favorite": true,
            "sensitive": false
        });
        assert!(metadata_bool(Some(&metadata), "favorite"));
        assert!(!metadata_bool(Some(&metadata), "sensitive"));
        assert!(!metadata_bool(Some(&metadata), "reprompt"));
        assert!(!metadata_bool(None, "favorite"));
    }

    #[test]
    fn import_metadata_rejects_unsupported_exports() {
        let mut params = PasswordsVaultImportParams {
            vault_id: None,
            format: Some(PASSWORDS_EXPORT_FORMAT.to_string()),
            version: Some(PASSWORDS_EXPORT_VERSION),
            attachments_included: Some(false),
            attachment_count: Some(0),
            attachment_bytes: Some(0),
            items: Vec::new(),
        };

        params.items = vec![PasswordsImportItem {
            title: "Example".to_string(),
            tags: None,
            sensitive: None,
            favorite: None,
            content: serde_json::json!({
                "type": "secure_note",
                "text": "example"
            }),
            attachments: Some(vec![PasswordsImportAttachment {
                attachment_id: None,
                filename: "example.txt".to_string(),
                content_type: Some("text/plain".to_string()),
                size_bytes: 7,
                content_base64: "ZXhhbXBsZQ==".to_string(),
            }]),
        }];
        assert!(validate_passwords_import_metadata(&params).is_err());

        params.items.clear();
        params.attachment_count = Some(1);
        assert!(validate_passwords_import_metadata(&params).is_err());

        params.attachment_count = Some(2);
        params.attachment_bytes = Some(14);
        params.attachments_included = Some(true);
        params.items = vec![PasswordsImportItem {
            title: "Example".to_string(),
            tags: None,
            sensitive: None,
            favorite: None,
            content: serde_json::json!({
                "type": "secure_note",
                "text": "example"
            }),
            attachments: Some(vec![
                PasswordsImportAttachment {
                    attachment_id: Some(
                        Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
                    ),
                    filename: "one.txt".to_string(),
                    content_type: Some("text/plain".to_string()),
                    size_bytes: 7,
                    content_base64: "ZXhhbXBsZQ==".to_string(),
                },
                PasswordsImportAttachment {
                    attachment_id: Some(
                        Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
                    ),
                    filename: "two.txt".to_string(),
                    content_type: Some("text/plain".to_string()),
                    size_bytes: 7,
                    content_base64: "ZXhhbXBsZQ==".to_string(),
                },
            ]),
        }];
        assert!(validate_passwords_import_metadata(&params).is_err());

        params.items.clear();
        params.attachments_included = Some(false);
        params.attachment_count = Some(0);
        params.attachment_bytes = Some(0);
        params.version = Some(PASSWORDS_EXPORT_VERSION + 1);
        assert!(validate_passwords_import_metadata(&params).is_err());

        params.version = Some(PASSWORDS_EXPORT_VERSION);
        params.format = Some("other-format".to_string());
        assert!(validate_passwords_import_metadata(&params).is_err());
    }

    pub(super) fn sample_policy_request() -> seren::DelegationPolicyRequestView {
        let timestamp: jiff::Timestamp = "2030-01-01T18:19:00Z".parse().unwrap();
        seren::DelegationPolicyRequestView {
            agent_display_name: "Hosted MCP".to_string(),
            agent_identity_id: Uuid::new_v4(),
            agent_kem_fingerprint: "kem-fp".to_string(),
            agent_kem_public: "kem-public".to_string(),
            agent_signing_fingerprint: "sig-fp".to_string(),
            agent_signing_public: "signing-public".to_string(),
            agent_target_kind: seren::DelegationAgentTargetKind::Bootstrap,
            allowed_access_levels: vec![seren::AccessLevel::Read],
            applied_at: None,
            applied_deployment_revision_id: None,
            created_at: timestamp,
            decided_at: None,
            deployment_id: None,
            deployment_revision_id: None,
            destination_organization_id: Uuid::new_v4(),
            effective_mapping: Vec::new(),
            effective_vault_access: vec![seren::DelegationEffectiveVaultAccess {
                access_level: seren::AccessLevel::Read,
                vault_id: Uuid::new_v4(),
            }],
            events: Vec::new(),
            expires_at: timestamp,
            grant_expires_at: Some(timestamp),
            nonce: "n".repeat(16),
            participants: Vec::new(),
            policy: seren::DelegationApprovalPolicy {
                allow_cross_organization: None,
                allow_same_principal_across_roles: None,
                stages: Vec::new(),
            },
            progress: seren::DelegationPolicyProgress {
                active_participants: 0,
                approved_participants: 0,
                granted_vaults: 0,
                mapped_fields: 0,
                requested_fields: 0,
                stages: Vec::new(),
            },
            request_id: Uuid::new_v4(),
            requested_fields: Vec::new(),
            requester_identity_id: Uuid::new_v4(),
            requester_user_id: Uuid::new_v4(),
            result_id: Uuid::new_v4(),
            scope_kind: seren::DelegationPolicyScopeKind::VaultAccess,
            status: seren::DelegationPolicyRequestStatus::Pending,
            supersedes_request_id: None,
            completion: None,
            vault_provisioning: None,
        }
    }

    #[test]
    fn policy_statuses_map_onto_the_hosted_grant_phases() {
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::Pending),
            HostedDelegationStatus::Pending
        );
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::PartiallyApproved),
            HostedDelegationStatus::Pending
        );
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::Approved),
            HostedDelegationStatus::Approved
        );
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::Applied),
            HostedDelegationStatus::Applied
        );
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::Declined),
            HostedDelegationStatus::Denied
        );
        assert_eq!(
            hosted_status_from_policy(DelegationPolicyRequestStatus::Cancelled),
            HostedDelegationStatus::Expired
        );
    }

    #[test]
    fn hosted_snapshot_uses_the_grant_deadline_after_approval() {
        let mut request = sample_policy_request();
        let approval_deadline = request.expires_at;
        let grant_deadline: jiff::Timestamp = "2031-01-01T18:19:00Z".parse().unwrap();
        request.grant_expires_at = Some(grant_deadline);

        let snapshot = hosted_delegation_snapshot(request);

        assert_eq!(snapshot.expires_at, grant_deadline);
        assert_ne!(snapshot.expires_at, approval_deadline);
    }

    #[test]
    fn hosted_access_create_pins_the_consent_response_to_the_request() {
        let record = sample_policy_request();
        let create = HostedVaultAccessCreate {
            request_id: record.request_id,
            user_id: record.requester_user_id,
            kem_public: &record.agent_kem_public,
            signing_public: &record.agent_signing_public,
            display_name: &record.agent_display_name,
            supersedes_request_id: None,
        };
        let wire = serde_json::json!({"data": {
            "request": record,
            "participant_capabilities": [{
                "participant_id": Uuid::new_v4(), "role": "owner", "stage": 1,
                "participant_capability": "fixture-consent"
            }]
        }});
        let decode =
            |value| created_hosted_delegation(serde_json::from_value(value).unwrap(), &create);
        assert_eq!(decode(wire.clone()).unwrap().request_id, create.request_id);
        for (field, other) in [
            ("request_id", serde_json::json!(Uuid::new_v4())),
            ("requester_user_id", serde_json::json!(Uuid::new_v4())),
            ("agent_kem_public", serde_json::json!("other-kem")),
            ("agent_signing_public", serde_json::json!("other-signing")),
        ] {
            let mut different = wire.clone();
            different["data"]["request"][field] = other;
            assert!(decode(different).is_err(), "{field}");
        }
    }

    #[test]
    fn hosted_vault_access_create_request_is_bootstrap_scoped() {
        let organization_id = Uuid::from_u128(1);
        let request_id = Uuid::from_u128(2);
        let user_id = Uuid::from_u128(3);
        let expires_at: jiff::Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
        let body = hosted_vault_access_create_request(HostedVaultAccessCreateRequest {
            organization_id,
            request_id,
            user_id,
            display_name: "Hosted MCP",
            kem_public: "kem",
            signing_public: "sig",
            expires_at,
            supersedes_request_id: Some(Uuid::from_u128(4)),
        });
        assert_eq!(
            body.scope_kind,
            seren::DelegationPolicyScopeKind::VaultAccess
        );
        assert_eq!(
            body.agent_target_kind,
            seren::DelegationAgentTargetKind::Bootstrap
        );
        assert!(body.requested_fields.is_empty());
        assert_eq!(body.destination_organization_id, organization_id);
        assert_eq!(body.request_id, Some(request_id));
        assert_eq!(body.supersedes_request_id, Some(Uuid::from_u128(4)));
        assert_eq!(body.participants[0].expected_user_id, Some(user_id));
    }

    #[test]
    fn request_access_params_accept_force_reconsent_flag() {
        let params: PasswordsRequestAccessParams = serde_json::from_value(serde_json::json!({
            "display_name": "Hosted MCP",
            "force": true
        }))
        .unwrap();

        assert_eq!(params.display_name.as_deref(), Some("Hosted MCP"));
        assert_eq!(params.force, Some(true));
    }

    #[test]
    fn force_reconsent_replaces_an_existing_pending_request() {
        assert_eq!(
            pending_hosted_access_action(true, HostedDelegationStatus::Pending, true),
            PendingHostedAccessAction::Replace
        );
        assert_eq!(
            pending_hosted_access_action(false, HostedDelegationStatus::Pending, false),
            PendingHostedAccessAction::Replace
        );
        assert_eq!(
            pending_hosted_access_action(false, HostedDelegationStatus::Pending, true),
            PendingHostedAccessAction::ReturnConsent
        );
        assert_eq!(
            pending_hosted_access_action(false, HostedDelegationStatus::Approved, true),
            PendingHostedAccessAction::ReturnConsent
        );
        assert_eq!(
            pending_hosted_access_action(false, HostedDelegationStatus::Denied, true),
            PendingHostedAccessAction::Replace
        );
        assert_eq!(
            pending_hosted_access_action(false, HostedDelegationStatus::Expired, true),
            PendingHostedAccessAction::Replace
        );
    }

    #[test]
    fn hosted_delegation_parser_accepts_direct_sdk_response() {
        let record = sample_policy_request();
        let body = serde_json::to_vec(&seren::DataResponseDelegationPolicyRequest {
            data: record.clone(),
        })
        .unwrap();

        let parsed = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(&body)
        .unwrap()
        .data;

        assert_eq!(parsed.request_id, record.request_id);
        assert_eq!(parsed.status, record.status);
    }

    #[test]
    fn hosted_delegation_parser_accepts_gateway_envelope() {
        let record = sample_policy_request();
        let upstream = serde_json::json!({
            "data": record,
        });
        let gateway = serde_json::json!({
            "data": {
                "status": 200,
                "body": upstream,
                "response_bytes": 123,
                "execution_time_ms": 4,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let parsed = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(serde_json::to_string(&gateway).unwrap().as_bytes())
        .unwrap()
        .data;

        assert_eq!(parsed.agent_display_name, "Hosted MCP");
        assert_eq!(parsed.status, seren::DelegationPolicyRequestStatus::Pending);
    }

    #[test]
    fn hosted_delegation_parser_surfaces_gateway_error_body() {
        let gateway = serde_json::json!({
            "data": {
                "status": 403,
                "body": {
                    "error": "Forbidden",
                    "message": "caller is not an active member of the target vault"
                },
                "response_bytes": 97,
                "execution_time_ms": 3,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let err = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(serde_json::to_string(&gateway).unwrap().as_bytes())
        .unwrap_err();

        assert!(err.contains("403 Forbidden"));
        assert!(err.contains("caller is not an active member"));
    }

    #[test]
    fn hosted_delegation_parser_surfaces_string_gateway_error_body() {
        let gateway = serde_json::json!({
            "data": {
                "status": 404,
                "body": "{\"error\":\"Not Found\",\"message\":\"approval target item not found\"}",
                "response_bytes": 67,
                "execution_time_ms": 3,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let err = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(serde_json::to_string(&gateway).unwrap().as_bytes())
        .unwrap_err();

        assert!(err.contains("404 Not Found"));
        assert!(err.contains("approval target item not found"));
    }

    #[test]
    fn hosted_delegation_parser_surfaces_gateway_error_without_body() {
        let gateway = serde_json::json!({
            "data": {
                "status": 451,
                "response_bytes": 0,
                "execution_time_ms": 3,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let err = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(serde_json::to_string(&gateway).unwrap().as_bytes())
        .unwrap_err();

        assert_eq!(
            err,
            "gateway returned upstream status 451 Unavailable For Legal Reasons"
        );
    }

    #[test]
    fn agent_freeze_response_parses_direct_and_gateway_envelope() {
        let direct = serde_json::to_vec(&seren::DataResponseAgentFreeze {
            data: seren::AgentFreezeResponse { revoked: 3 },
        })
        .unwrap();
        let parsed =
            crate::server::decode_publisher_gateway_body::<seren::DataResponseAgentFreeze>(&direct)
                .unwrap();
        assert_eq!(parsed.data.revoked, 3);

        let gateway = serde_json::json!({
            "data": {
                "status": 200,
                "body": { "data": { "revoked": 3 } },
                "response_bytes": 42,
                "execution_time_ms": 2,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let parsed =
            crate::server::decode_publisher_gateway_body::<seren::DataResponseAgentFreeze>(
                serde_json::to_string(&gateway).unwrap().as_bytes(),
            )
            .unwrap();
        assert_eq!(parsed.data.revoked, 3);
    }

    #[test]
    fn hosted_delegation_parser_accepts_string_gateway_body() {
        let record = sample_policy_request();
        let upstream = serde_json::json!({
            "data": record,
        });
        let gateway = serde_json::json!({
            "data": {
                "status": 200,
                "body": upstream.to_string(),
                "response_bytes": 123,
                "execution_time_ms": 4,
                "cost": "0",
                "asset_symbol": "USDC",
                "payment_source": "none"
            }
        });
        let parsed = crate::server::decode_publisher_gateway_body::<
            seren::DataResponseDelegationPolicyRequest,
        >(serde_json::to_string(&gateway).unwrap().as_bytes())
        .unwrap()
        .data;

        assert_eq!(parsed.agent_display_name, "Hosted MCP");
        assert_eq!(parsed.status, seren::DelegationPolicyRequestStatus::Pending);
    }

    #[tokio::test]
    async fn read_master_password_reads_file_and_strips_one_newline() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file, "hunter22").unwrap();
        let value = read_master_password(Some(file.path())).await.unwrap();
        assert_eq!(value.as_slice(), b"hunter22".as_slice());
    }

    #[tokio::test]
    async fn read_master_password_rejects_empty_file() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file).unwrap();
        let err = read_master_password(Some(file.path())).await.unwrap_err();
        assert!(err.message.contains("empty"));
    }

    #[tokio::test]
    async fn read_master_password_rejects_short_file() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file, "short").unwrap();
        let err = read_master_password(Some(file.path())).await.unwrap_err();
        assert!(err.message.contains("at least 8"));
    }
}

#[cfg(test)]
pub(crate) mod access_tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub(crate) async fn vault_selection_fixture(
        count: usize,
        sync_status: u16,
    ) -> (SerenMcpServer, MockServer, Vec<Uuid>) {
        let gateway = MockServer::start().await;
        let identity_id = Uuid::new_v4();
        let kem = IdentityKemKeypair::generate();
        let ids: Vec<_> = (0..count).map(|_| Uuid::new_v4()).collect();
        let records: Vec<_> = ids.iter().enumerate().map(|(index, id)| {
            let key = generate_vault_key();
            json!({
                "vault_id": id,
                "name_ciphertext": BASE64.encode(encrypt_vault_name(&key, id.as_bytes(), &format!("Vault {index}"))),
                "wrapped_vault_key": BASE64.encode(wrap_vault_key_for_identity(&key, &kem.public))
            })
        }).collect();
        Mock::given(method("GET"))
            .and(path("/publishers/seren-passwords/identities/me"))
            .and(header("authorization", "Bearer selected-vault-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                "identity_id": identity_id, "kind": "agent", "owner_user_id": Uuid::new_v4(),
                "display_name": "Synthetic caller", "kem_public_key": BASE64.encode(kem.public.as_bytes()),
                "signing_public_key": BASE64.encode([0u8; 32]), "key_provenance": {},
                "created_at": "2026-10-20T00:00:00Z", "updated_at": "2026-10-20T00:00:00Z"
            }})))
            .expect(1)
            .mount(&gateway).await;
        Mock::given(method("GET"))
            .and(path("/publishers/seren-passwords/sync"))
            .and(header("authorization", "Bearer selected-vault-token"))
            .respond_with(
                ResponseTemplate::new(sync_status).set_body_json(json!({"data": {
                    "vaults": records, "item_overviews": [], "memberships": []
                }})),
            )
            .expect(1)
            .mount(&gateway)
            .await;
        let server = crate::server::tests::passwords_test_server(
            &gateway.uri(),
            Some(PasswordsAgentIdentity {
                api_key: Zeroizing::new("selected-vault-token".into()),
                kem_private: kem.private,
            }),
            None,
        );
        (server, gateway, ids)
    }

    fn result_json(result: CallToolResult) -> Value {
        serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
    }

    async fn items(
        server: &SerenMcpServer,
        vault_id: Option<Uuid>,
    ) -> Result<CallToolResult, McpError> {
        server
            .passwords_items_list(
                Parameters(PasswordsItemsListParams { vault_id }),
                Extensions::default(),
            )
            .await
    }

    #[tokio::test]
    async fn zero_vaults_report_no_accessible_vault() {
        let (server, gateway, _) = vault_selection_fixture(0, 200).await;
        let error = items(&server, None).await.unwrap_err();
        assert!(
            error
                .message
                .contains("no password vault is accessible to this account")
        );
        assert!(!error.message.contains("multiple vaults"));
        let data = error.data.unwrap();
        assert_eq!(data["accessible_vaults"], 0);
        assert_eq!(
            data["next_step"],
            "ask a vault admin to grant this identity membership, or use an identity that has one"
        );
        gateway.verify().await;
    }

    #[tokio::test]
    async fn zero_vault_guidance_matches_hosted_and_local_modes() {
        for hosted in [false, true] {
            let (server, gateway, _) = vault_selection_fixture(0, 200).await;
            let client = server
                .passwords_vault_client(&Extensions::default())
                .await
                .unwrap();
            let mut mode_server =
                crate::server::tests::passwords_test_server(&gateway.uri(), None, None);
            mode_server.passwords_local_mode = !hosted;
            let error = mode_server
                .select_passwords_vault(&client, None)
                .await
                .unwrap_err();
            let step = error.data.unwrap()["next_step"]
                .as_str()
                .unwrap()
                .to_owned();
            if hosted {
                assert_eq!(
                    step,
                    "call passwords_request_access (force=true if a grant exists) and approve at least one vault"
                );
            } else {
                assert_eq!(
                    step,
                    "ask a vault admin to grant this identity membership, or use an identity that has one"
                );
            }
            gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn one_vault_is_selected_implicitly() {
        let (server, gateway, ids) = vault_selection_fixture(1, 200).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/publishers/seren-passwords/vaults/{}/items",
                ids[0]
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .expect(1)
            .mount(&gateway)
            .await;
        assert_eq!(result_json(items(&server, None).await.unwrap()), json!([]));
        gateway.verify().await;
    }

    #[tokio::test]
    async fn many_vaults_require_an_explicit_choice_with_candidates() {
        let (server, gateway, ids) = vault_selection_fixture(2, 200).await;
        let error = items(&server, None).await.unwrap_err();
        assert_eq!(error.message, "multiple vaults found; pass vault_id");
        assert_eq!(
            error.data.unwrap()["vaults"],
            json!([
                {"vault_id": ids[0], "name": "Vault 0"}, {"vault_id": ids[1], "name": "Vault 1"}
            ])
        );
        gateway.verify().await;
    }

    #[tokio::test]
    async fn explicit_inaccessible_vault_is_still_refused() {
        let (server, gateway, _) = vault_selection_fixture(1, 200).await;
        let missing = Uuid::new_v4();
        assert_eq!(
            items(&server, Some(missing)).await.unwrap_err().message,
            format!("vault {missing} is not available to this account")
        );
        gateway.verify().await;
    }

    #[tokio::test]
    async fn sync_failure_is_not_an_empty_vault_list() {
        let (server, gateway, _) = vault_selection_fixture(0, 503).await;
        let error = items(&server, None).await.unwrap_err();
        assert_eq!(error.message, "vault server returned status 503");
        assert!(error.data.is_none());
        gateway.verify().await;
    }

    #[tokio::test]
    async fn vaults_list_preserves_its_empty_array() {
        let (server, gateway, _) = vault_selection_fixture(0, 200).await;
        assert_eq!(
            result_json(
                server
                    .passwords_vaults_list(Extensions::default())
                    .await
                    .unwrap()
            ),
            json!([])
        );
        gateway.verify().await;
    }
}

#[cfg(test)]
mod hosted_grant_tests {
    use super::*;
    use crate::oauth::store::{TokenStore, integration_tests_enabled, test_token_store};
    use serde_json::{Value, json};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct HostedFixture {
        store: Arc<TokenStore>,
        subject: crate::oauth::store::HostedPasswordsCredentialSubject,
        gateway: MockServer,
        server: SerenMcpServer,
        user_id: Uuid,
        identity_id: Uuid,
        organization_id: Uuid,
        kem: IdentityKemKeypair,
        vault_ids: Vec<Uuid>,
    }

    impl HostedFixture {
        async fn new(store: Arc<TokenStore>) -> Self {
            Self::new_for_subject(
                store,
                crate::oauth::store::HostedPasswordsCredentialSubject::User,
            )
            .await
        }

        async fn new_for_subject(
            store: Arc<TokenStore>,
            subject: crate::oauth::store::HostedPasswordsCredentialSubject,
        ) -> Self {
            let gateway = MockServer::start().await;
            let user_id = Uuid::new_v4();
            let identity_id = Uuid::new_v4();
            let kem = IdentityKemKeypair::generate();
            let vault_ids = vec![Uuid::new_v4(), Uuid::new_v4()];
            store
                .upsert_hosted_passwords_agent(HostedPasswordsAgentUpsert {
                    user_id,
                    credential_subject: &subject.storage_key(),
                    identity_id,
                    display_name: "Prior agent",
                    kem_private: &BASE64.encode(kem.private.as_bytes()),
                    api_key_id: None,
                    api_key_organization_id: None,
                    api_key: if subject.is_user_api_key() {
                        None
                    } else {
                        Some("stored-agent-token")
                    },
                    granted_vaults: &json!(
                        vault_ids
                            .iter()
                            .map(|id| json!({"vault_id": id}))
                            .collect::<Vec<_>>()
                    ),
                })
                .await
                .unwrap();
            // Verification must ignore a different startup identity.
            let server = crate::server::tests::passwords_test_server(
                &gateway.uri(),
                Some(PasswordsAgentIdentity {
                    api_key: Zeroizing::new("wrong-startup-token".into()),
                    kem_private: IdentityKemKeypair::generate().private,
                }),
                Some(store.clone()),
            );
            Self {
                store,
                subject,
                gateway,
                server,
                user_id,
                identity_id,
                organization_id: Uuid::new_v4(),
                kem,
                vault_ids,
            }
        }

        fn extensions(&self) -> Extensions {
            let request = axum::http::Request::builder()
                .header("x-user-id", self.user_id.to_string())
                .body(())
                .unwrap();
            let (mut parts, _) = request.into_parts();
            let credential = match self.subject {
                crate::oauth::store::HostedPasswordsCredentialSubject::User => {
                    crate::SerenRequestCredential::UserSession
                }
                crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(id) => {
                    crate::SerenRequestCredential::UserApiKey {
                        api_key_id: Some(id),
                        api_key_scopes: None,
                    }
                }
            };
            parts.extensions.insert(crate::SerenRequestAuthContext {
                user_id: self.user_id,
                email: None,
                credential,
            });
            let mut extensions = Extensions::default();
            extensions.insert(parts);
            extensions
        }

        async fn snapshot(&self) -> Value {
            sqlx::query_scalar("SELECT to_jsonb(agent) FROM mcp_oauth.hosted_passwords_agents agent WHERE user_id = $1 AND credential_subject = $2")
                .bind(self.user_id).bind(self.subject.storage_key()).fetch_one(self.store.pool()).await.unwrap()
        }

        async fn request_access(&self, force: bool) -> Value {
            output(
                self.server
                    .passwords_request_access(
                        Parameters(PasswordsRequestAccessParams {
                            display_name: None,
                            force: Some(force),
                        }),
                        self.extensions(),
                    )
                    .await
                    .unwrap(),
            )
        }

        fn identity_response(&self) -> Value {
            json!({"data": {
                "identity_id": self.identity_id, "kind": "agent", "owner_user_id": self.user_id,
                "display_name": "Prior agent", "kem_public_key": BASE64.encode(self.kem.public.as_bytes()),
                "signing_public_key": BASE64.encode([0u8; 32]), "key_provenance": {},
                "created_at": "2026-10-20T00:00:00Z", "updated_at": "2026-10-20T00:00:00Z"
            }})
        }

        async fn mock_access(
            &self,
            identity_status: u16,
            sync_status: u16,
            accessible: &[Uuid],
            envelope: bool,
        ) {
            let authorization = if self.subject.is_user_api_key() {
                "Bearer test-key"
            } else {
                "Bearer stored-agent-token"
            };
            self.mock_access_as(
                authorization,
                identity_status,
                sync_status,
                accessible,
                envelope,
            )
            .await;
        }

        async fn mock_access_as(
            &self,
            authorization: &str,
            identity_status: u16,
            sync_status: u16,
            accessible: &[Uuid],
            envelope: bool,
        ) {
            let identity_body = if identity_status == 200 {
                self.identity_response()
            } else {
                json!({"error": "secret-should-not-leak"})
            };
            let response = if envelope {
                ResponseTemplate::new(200).set_body_json(
                    json!({"data": {"status": identity_status, "body": identity_body}}),
                )
            } else {
                ResponseTemplate::new(identity_status).set_body_json(identity_body)
            };
            Mock::given(method("GET"))
                .and(path("/publishers/seren-passwords/identities/me"))
                .and(header("authorization", authorization))
                .respond_with(response)
                .expect(1)
                .mount(&self.gateway)
                .await;
            if identity_status != 200 {
                return;
            }
            let vaults: Vec<_> = accessible.iter().map(|id| {
                let key = generate_vault_key();
                json!({"vault_id": id, "name_ciphertext": BASE64.encode(encrypt_vault_name(&key, id.as_bytes(), "Accessible vault")),
                    "wrapped_vault_key": BASE64.encode(wrap_vault_key_for_identity(&key, &self.kem.public))})
            }).collect();
            let body = if sync_status == 200 {
                json!({"data": {"vaults": vaults, "item_overviews": [], "memberships": []}})
            } else {
                json!({"error": "secret-should-not-leak"})
            };
            Mock::given(method("GET"))
                .and(path("/publishers/seren-passwords/sync"))
                .and(header("authorization", authorization))
                .respond_with(ResponseTemplate::new(sync_status).set_body_json(body))
                .expect(1)
                .mount(&self.gateway)
                .await;
        }

        async fn seed_pending(
            &self,
            identity_id: Uuid,
            status: DelegationPolicyRequestStatus,
            vault_ids: &[Uuid],
        ) -> seren::DelegationPolicyRequestView {
            let mut record = super::tests::sample_policy_request();
            record.requester_user_id = self.user_id;
            record.agent_identity_id = identity_id;
            record.status = status;
            record.agent_kem_public = BASE64.encode(self.kem.public.as_bytes());
            record.agent_signing_public = BASE64.encode([0u8; 32]);
            record.agent_display_name = "Replacement agent".into();
            record.effective_vault_access = vault_ids
                .iter()
                .map(|id| seren::DelegationEffectiveVaultAccess {
                    access_level: seren::AccessLevel::Read,
                    vault_id: *id,
                })
                .collect();
            let saved = self
                .store
                .save_pending_hosted_passwords_agent(PendingHostedPasswordsAgentRequest {
                    expected_request_id: None,
                    user_id: self.user_id,
                    credential_subject: &self.subject.storage_key(),
                    request_id: record.request_id,
                    display_name: &record.agent_display_name,
                    kem_public: &record.agent_kem_public,
                    signing_public: &record.agent_signing_public,
                    kem_private: &BASE64.encode(self.kem.private.as_bytes()),
                    consent_capability: Some("synthetic-consent-capability"),
                    expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
                })
                .await
                .unwrap();
            assert!(saved);
            self.mock_policy(&record).await;
            record
        }

        async fn mock_policy(&self, record: &seren::DelegationPolicyRequestView) {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/publishers/seren-passwords/delegations/{}",
                    record.request_id
                )))
                .and(header("authorization", "Bearer test-key"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": record})))
                .expect(1)
                .mount(&self.gateway)
                .await;
        }

        async fn mint_key(&self) -> (Uuid, Uuid) {
            let id = Uuid::new_v4();
            let organization_id = Uuid::new_v4();
            Mock::given(method("POST")).and(path("/organizations/default/api-keys"))
                .and(header("authorization", "Bearer test-key"))
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({"data": {
                    "id": id, "key_id": "not-the-revocation-id", "api_key": "new-agent-token", "name": "Replacement agent (seren-passwords hosted MCP)",
                    "organization_id": organization_id, "key_type": "agent", "created_at": "2026-10-25T00:00:00Z"
                }}))).expect(1).mount(&self.gateway).await;
            (id, organization_id)
        }

        async fn finalize(&self, request_id: Uuid) -> Value {
            output(
                self.server
                    .passwords_grant_status(
                        Parameters(PasswordsGrantStatusParams { request_id }),
                        self.extensions(),
                    )
                    .await
                    .unwrap(),
            )
        }
    }

    fn output(result: CallToolResult) -> Value {
        serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
    }

    #[tokio::test]
    async fn hosted_grant_verification_distinguishes_access_and_service_failures() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for (name, identity_status, sync_status, count, status, detail, envelope) in [
            (
                "gateway unauthorized",
                401,
                200,
                0,
                "verification_failed",
                "",
                false,
            ),
            (
                "gateway not found",
                404,
                200,
                0,
                "verification_failed",
                "",
                false,
            ),
            (
                "producer unauthenticated",
                401,
                200,
                0,
                "verification_failed",
                "",
                true,
            ),
            (
                "producer identity not found",
                404,
                200,
                0,
                "grant_unusable",
                "identity_unavailable",
                true,
            ),
            (
                "zero",
                200,
                200,
                0,
                "grant_unusable",
                "no_accessible_vaults",
                false,
            ),
            ("partial", 200, 200, 1, "already_granted", "partial", false),
            ("full", 200, 200, 2, "already_granted", "full", true),
            (
                "identity service failure",
                503,
                200,
                0,
                "verification_failed",
                "",
                false,
            ),
            (
                "sync service failure",
                200,
                503,
                0,
                "verification_failed",
                "",
                false,
            ),
            (
                "identity forbidden",
                403,
                200,
                0,
                "verification_failed",
                "",
                false,
            ),
        ] {
            let fixture = HostedFixture::new(store.clone()).await;
            fixture
                .mock_access(
                    identity_status,
                    sync_status,
                    &fixture.vault_ids[..count],
                    envelope,
                )
                .await;
            let before = fixture.snapshot().await;
            let result = fixture.request_access(false).await;
            assert_eq!(result["status"], status, "{name}: {result}");
            assert!(result.get("consent_url").is_none());
            assert!(!result.to_string().contains("secret-should-not-leak"));
            match status {
                "already_granted" => {
                    assert_eq!(result["access"], detail);
                    assert_eq!(
                        result["accessible_vaults"],
                        json!(
                            fixture.vault_ids[..count]
                                .iter()
                                .map(|id| json!({"vault_id": id, "name": "Accessible vault"}))
                                .collect::<Vec<_>>()
                        )
                    );
                    assert_eq!(
                        result["inaccessible_vault_ids"],
                        json!(&fixture.vault_ids[count..])
                    );
                }
                "grant_unusable" => assert_eq!(result["reason"], detail),
                "verification_failed" => {
                    assert!(result.get("reason").is_none());
                    assert_eq!(result["next_step"], GRANT_RETRY_NEXT_STEP);
                    assert!(!result["error"].as_str().unwrap().contains("no access"));
                }
                _ => unreachable!(),
            }
            assert_eq!(fixture.snapshot().await, before);
            assert!(
                store
                    .get_pending_hosted_passwords_agent_for_subject(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                fixture
                    .gateway
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .all(|request| request.method == "GET")
            );
            fixture.gateway.verify().await;
            eprintln!("verified {name}; saved row unchanged, no consent created");
        }
    }

    #[tokio::test]
    async fn saved_grant_credential_is_shared_by_verification_and_vault_tools() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for subject in [
            crate::oauth::store::HostedPasswordsCredentialSubject::User,
            crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(Uuid::new_v4()),
        ] {
            let fixture = HostedFixture::new_for_subject(store.clone(), subject).await;
            let before = fixture.snapshot().await;
            fixture
                .mock_access(200, 200, &fixture.vault_ids, false)
                .await;
            let verified = fixture.request_access(false).await;
            assert_eq!(verified["status"], "already_granted");
            assert_eq!(verified["access"], "full");
            fixture.gateway.verify().await;
            fixture.gateway.reset().await;

            fixture
                .mock_access(200, 200, &fixture.vault_ids, false)
                .await;
            let server = crate::server::tests::passwords_test_server(
                &fixture.gateway.uri(),
                None,
                Some(store.clone()),
            );
            let vaults = output(
                server
                    .passwords_vaults_list(fixture.extensions())
                    .await
                    .unwrap(),
            );
            assert_eq!(vaults.as_array().unwrap().len(), fixture.vault_ids.len());
            for id in &fixture.vault_ids {
                assert!(vaults.as_array().unwrap().iter().any(|vault| {
                    vault["vault_id"] == id.to_string() && vault["name"] == "Accessible vault"
                }));
            }
            assert_eq!(fixture.snapshot().await, before);
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn cancelled_replacement_preserves_previous_grant() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for status in [
            DelegationPolicyRequestStatus::Declined,
            DelegationPolicyRequestStatus::Expired,
            DelegationPolicyRequestStatus::Cancelled,
        ] {
            let fixture = HostedFixture::new(store.clone()).await;
            let before = fixture.snapshot().await;
            Mock::given(method("GET")).and(path("/organizations"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [{
                    "id": Uuid::new_v4(), "name": "Synthetic organization", "slug": "synthetic", "is_personal": true,
                    "created_by": fixture.user_id, "created_at": "2026-10-25T00:00:00Z", "updated_at": "2026-10-25T00:00:00Z"
                }]}))).expect(1).mount(&fixture.gateway).await;
            let user_id = fixture.user_id;
            let record_slot = Arc::new(std::sync::Mutex::new(None));
            let response_record = record_slot.clone();
            Mock::given(method("POST")).and(path("/publishers/seren-passwords/delegations"))
                .respond_with(move |request: &wiremock::Request| {
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    assert!(body.get("supersedes_request_id").is_none_or(Value::is_null));
                    let mut record = super::tests::sample_policy_request();
                    record.request_id = serde_json::from_value(body["request_id"].clone()).unwrap();
                    record.requester_user_id = user_id;
                    record.agent_kem_public = body["agent_kem_public"].as_str().unwrap().into();
                    record.agent_signing_public = body["agent_signing_public"].as_str().unwrap().into();
                    record.expires_at = jiff::Timestamp::now().checked_add(jiff::SignedDuration::from_hours(1)).unwrap();
                    let wire = json!({"data": {"request": record, "participant_capabilities": [{
                        "participant_id": Uuid::new_v4(), "role": "owner", "stage": 0, "participant_capability": "synthetic-consent-capability"
                    }]}});
                    *response_record.lock().unwrap() = Some(record);
                    ResponseTemplate::new(200).set_body_json(wire)
                }).expect(1).mount(&fixture.gateway).await;
            let pending = fixture.request_access(true).await;
            assert_eq!(pending["status"], "pending");
            assert!(
                pending["consent_url"]
                    .as_str()
                    .unwrap()
                    .contains("/grant#capability=")
            );
            assert_eq!(fixture.snapshot().await, before);
            let mut record = record_slot.lock().unwrap().take().unwrap();
            record.status = status;
            fixture.mock_policy(&record).await;
            let result = fixture.finalize(record.request_id).await;
            assert!(matches!(
                result["status"].as_str(),
                Some("denied" | "expired")
            ));
            assert!(
                store
                    .get_pending_hosted_passwords_agent_for_subject(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .is_none()
            );
            fixture
                .mock_access(200, 200, &fixture.vault_ids, false)
                .await;
            assert_eq!(
                fixture.request_access(false).await["status"],
                "already_granted"
            );
            assert_eq!(fixture.snapshot().await, before);
            let requests = fixture.gateway.received_requests().await.unwrap();
            assert!(
                !requests
                    .iter()
                    .any(|request| request.url.path().contains("revoke")
                        || request.method == "DELETE"
                        || request.url.path().ends_with("api-keys"))
            );
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn approval_without_vaults_explains_reconsent() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let fixture = HostedFixture::new(Arc::new(store)).await;
        // A first grant has no previous key to report alongside the reconsent step.
        fixture
            .store
            .delete_hosted_passwords_agent(fixture.user_id, fixture.identity_id)
            .await
            .unwrap();
        let record = fixture
            .seed_pending(
                fixture.identity_id,
                DelegationPolicyRequestStatus::Applied,
                &[],
            )
            .await;
        fixture.mint_key().await;
        let result = fixture.finalize(record.request_id).await;
        assert_eq!(result["status"], "granted");
        assert_eq!(result["granted_vault_ids"], json!([]));
        assert_eq!(result["next_step"], EMPTY_APPROVAL_NEXT_STEP);
        assert!(
            !result
                .as_object()
                .unwrap()
                .keys()
                .any(|key| key.starts_with("leftover_"))
        );
        assert_eq!(
            fixture
                .store
                .get_hosted_passwords_agent(fixture.user_id, "user")
                .await
                .unwrap()
                .unwrap()
                .granted_vaults,
            json!([])
        );
        fixture.gateway.verify().await;
    }

    #[tokio::test]
    async fn hosted_grant_verification_rejects_identity_binding_mismatch() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for field in ["identity_id", "owner_user_id"] {
            let fixture = HostedFixture::new(store.clone()).await;
            let before = fixture.snapshot().await;
            let mut identity = fixture.identity_response();
            identity["data"][field] = json!(Uuid::new_v4());
            Mock::given(method("GET"))
                .and(path("/publishers/seren-passwords/identities/me"))
                .and(header("authorization", "Bearer stored-agent-token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(identity))
                .expect(1)
                .mount(&fixture.gateway)
                .await;
            let result = fixture.request_access(false).await;
            assert_eq!(result["status"], "verification_failed");
            assert!(
                result["error"]
                    .as_str()
                    .unwrap()
                    .contains("saved identity binding")
            );
            assert_eq!(fixture.snapshot().await, before);
            assert_eq!(fixture.gateway.received_requests().await.unwrap().len(), 1);
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn hosted_user_api_key_forbidden_is_not_reported_as_revoked() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for envelope in [false, true] {
            let fixture = HostedFixture::new_for_subject(
                store.clone(),
                crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(Uuid::new_v4()),
            )
            .await;
            let before = fixture.snapshot().await;
            fixture.mock_access(403, 200, &[], envelope).await;
            let result = fixture.request_access(false).await;
            assert_eq!(result["status"], "verification_failed");
            assert!(result.get("reason").is_none());
            assert!(result["error"].as_str().unwrap().contains("HTTP 403"));
            assert!(!result.to_string().contains("secret-should-not-leak"));
            assert_eq!(fixture.snapshot().await, before);
            assert_eq!(fixture.gateway.received_requests().await.unwrap().len(), 1);
            fixture.gateway.verify().await;
        }
    }

    impl HostedFixture {
        async fn set_previous_key_id(&self, id: Uuid) {
            let agent = self
                .store
                .get_hosted_passwords_agent(self.user_id, &self.subject.storage_key())
                .await
                .unwrap()
                .unwrap();
            self.store
                .upsert_hosted_passwords_agent(HostedPasswordsAgentUpsert {
                    user_id: self.user_id,
                    credential_subject: &self.subject.storage_key(),
                    identity_id: agent.identity_id,
                    display_name: &agent.display_name,
                    kem_private: &agent.kem_private,
                    api_key: agent.api_key.as_deref().map(|key| key.as_str()),
                    api_key_id: Some(id),
                    api_key_organization_id: Some(self.organization_id),
                    granted_vaults: &agent.granted_vaults,
                })
                .await
                .unwrap();
        }

        /// A direct status is the gateway's own. An envelope carries the Passwords
        /// status; a direct error keeps a revoked-looking body so only status decides.
        async fn mock_identity_revoke(&self, status: u16, envelope: bool) {
            let response = if envelope {
                let body = if status == 200 {
                    json!({"data": {"revoked": true}})
                } else {
                    json!({"error": "identity not found"})
                };
                ResponseTemplate::new(200)
                    .set_body_json(json!({"data": {"status": status, "body": body}}))
            } else {
                ResponseTemplate::new(status).set_body_json(json!({"data": {"revoked": true}}))
            };
            Mock::given(method("POST"))
                .and(path(format!(
                    "/publishers/seren-passwords/identities/{}/revoke",
                    self.identity_id
                )))
                .and(header("authorization", "Bearer test-key"))
                .respond_with(response)
                .expect(1)
                .mount(&self.gateway)
                .await;
        }

        async fn mock_key_revoke(&self, id: Uuid, status: u16) {
            Mock::given(method("DELETE"))
                .and(path(format!(
                    "/organizations/{}/api-keys/{id}",
                    self.organization_id
                )))
                .and(header("authorization", "Bearer test-key"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&self.gateway)
                .await;
        }
    }

    #[tokio::test]
    async fn replacement_revokes_previous_identity_and_key_once() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for (identity_status, envelope, key_status) in
            [(200, false, 200), (200, true, 200), (404, true, 404)]
        {
            let fixture = HostedFixture::new(store.clone()).await;
            let previous_key_id = Uuid::new_v4();
            fixture.set_previous_key_id(previous_key_id).await;
            let replacement_id = Uuid::new_v4();
            let record = fixture
                .seed_pending(
                    replacement_id,
                    DelegationPolicyRequestStatus::Applied,
                    &fixture.vault_ids,
                )
                .await;
            let (new_key_id, new_key_organization_id) = fixture.mint_key().await;
            fixture
                .mock_identity_revoke(identity_status, envelope)
                .await;
            fixture.mock_key_revoke(previous_key_id, key_status).await;
            let result = fixture.finalize(record.request_id).await;
            assert_eq!(result["status"], "granted");
            assert_eq!(result["replaced_identity_id"], json!(fixture.identity_id));
            assert_eq!(result["revoked_api_key_id"], json!(previous_key_id));
            assert!(
                !result
                    .as_object()
                    .unwrap()
                    .keys()
                    .any(|key| key.starts_with("leftover_"))
            );
            let saved = store
                .get_hosted_passwords_agent(fixture.user_id, "user")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.identity_id, replacement_id);
            assert_eq!(saved.api_key_id, Some(new_key_id));
            assert_eq!(saved.api_key_organization_id, Some(new_key_organization_id));
            assert_eq!(saved.api_key.unwrap().as_str(), "new-agent-token");
            assert!(
                store
                    .get_pending_hosted_passwords_agent_for_subject(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .is_none()
            );
            let requests = fixture.gateway.received_requests().await.unwrap();
            let identity_index = requests
                .iter()
                .position(|request| request.url.path().ends_with("/revoke"))
                .unwrap();
            assert!(requests.iter().all(|request| {
                !request
                    .url
                    .path()
                    .starts_with("/organizations/default/api-keys/")
            }));
            let key_index = requests
                .iter()
                .position(|request| request.method == "DELETE")
                .unwrap();
            assert!(identity_index < key_index);
            // Finalization cannot apply cleanup a second time after consuming the pending row.
            assert!(
                fixture
                    .server
                    .passwords_grant_status(
                        Parameters(PasswordsGrantStatusParams {
                            request_id: record.request_id
                        }),
                        fixture.extensions()
                    )
                    .await
                    .is_err()
            );
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn same_identity_finalization_revokes_nothing() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let fixture = HostedFixture::new(Arc::new(store)).await;
        let previous_key_id = Uuid::new_v4();
        fixture.set_previous_key_id(previous_key_id).await;
        let record = fixture
            .seed_pending(
                fixture.identity_id,
                DelegationPolicyRequestStatus::Applied,
                &fixture.vault_ids,
            )
            .await;
        let (new_key_id, _) = fixture.mint_key().await;
        let result = fixture.finalize(record.request_id).await;
        assert_eq!(result["status"], "granted");
        assert!(result.get("replaced_identity_id").is_none());
        assert!(result.get("revoked_api_key_id").is_none());
        assert!(result.get("leftover_identity_id").is_none());
        // The fresh key replaces the saved binding; the previous key stays active
        // and is disclosed rather than revoked.
        assert_eq!(result["leftover_api_key_id"], json!(previous_key_id));
        assert_eq!(
            result["leftover_api_key_organization_id"],
            json!(fixture.organization_id)
        );
        assert!(
            result["next_step"]
                .as_str()
                .unwrap()
                .contains("revoke_api_key")
        );
        let saved = fixture
            .store
            .get_hosted_passwords_agent(fixture.user_id, "user")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.identity_id, fixture.identity_id);
        assert_eq!(saved.api_key_id, Some(new_key_id));
        assert!(
            !fixture
                .gateway
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(
                    |request| request.url.path().ends_with("/revoke") || request.method == "DELETE"
                )
        );
        fixture.gateway.verify().await;
    }

    #[tokio::test]
    async fn failed_revocation_keeps_new_grant_and_reports_leftovers() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        // Neither a gateway 404 nor an enveloped Passwords failure proves revocation.
        for (identity_status, envelope, key_status, identity_leftover) in [
            (500, false, 200, true),
            (200, false, 500, false),
            (500, false, 500, true),
            (404, false, 200, true),
            (500, true, 200, true),
        ] {
            let fixture = HostedFixture::new(store.clone()).await;
            let old_key_id = Uuid::new_v4();
            fixture.set_previous_key_id(old_key_id).await;
            let new_identity = Uuid::new_v4();
            let record = fixture
                .seed_pending(new_identity, DelegationPolicyRequestStatus::Applied, &[])
                .await;
            fixture.mint_key().await;
            fixture
                .mock_identity_revoke(identity_status, envelope)
                .await;
            fixture.mock_key_revoke(old_key_id, key_status).await;
            let result = fixture.finalize(record.request_id).await;
            assert_eq!(result["status"], "granted");
            assert_eq!(
                store
                    .get_hosted_passwords_agent(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .unwrap()
                    .identity_id,
                new_identity
            );
            if identity_leftover {
                assert_eq!(result["leftover_identity_id"], json!(fixture.identity_id));
            } else {
                assert!(result.get("leftover_identity_id").is_none());
            }
            if key_status == 500 {
                assert_eq!(result["leftover_api_key_id"], json!(old_key_id));
                assert_eq!(
                    result["leftover_api_key_organization_id"],
                    json!(fixture.organization_id)
                );
            } else {
                assert_eq!(result["revoked_api_key_id"], json!(old_key_id));
            }
            let step = result["next_step"].as_str().unwrap();
            assert!(step.contains("passwords_agents_freeze") && step.contains("revoke_api_key"));
            assert!(step.contains("selected no vault"));
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn legacy_key_cleanup_requires_exact_binding() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for missing_organization in [false, true] {
            let fixture = HostedFixture::new(store.clone()).await;
            let old_key_id = Uuid::new_v4();
            if missing_organization {
                let previous = store
                    .get_hosted_passwords_agent(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .unwrap();
                store
                    .upsert_hosted_passwords_agent(HostedPasswordsAgentUpsert {
                        user_id: fixture.user_id,
                        credential_subject: "user",
                        identity_id: previous.identity_id,
                        display_name: &previous.display_name,
                        kem_private: &previous.kem_private,
                        api_key: previous.api_key.as_deref().map(|key| key.as_str()),
                        api_key_id: Some(old_key_id),
                        api_key_organization_id: None,
                        granted_vaults: &previous.granted_vaults,
                    })
                    .await
                    .unwrap();
            }
            // Even a uniquely matching name is not a credential binding. The list
            // endpoint is an observable trap: cleanup must not request candidates.
            Mock::given(method("GET"))
                .and(path("/organizations/default/api-keys"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [{
                    "id": old_key_id, "key_id": "opaque-key-id",
                    "name": "Prior agent (seren-passwords hosted MCP)",
                    "key_type": "agent", "key_prefix": "synthetic",
                    "organization_id": fixture.organization_id,
                    "created_at": "2026-10-25T00:00:00Z"
                }]})))
                .expect(0)
                .mount(&fixture.gateway)
                .await;
            let record = fixture
                .seed_pending(
                    Uuid::new_v4(),
                    DelegationPolicyRequestStatus::Applied,
                    &fixture.vault_ids,
                )
                .await;
            fixture.mint_key().await;
            fixture.mock_identity_revoke(200, false).await;
            let result = fixture.finalize(record.request_id).await;
            assert_eq!(result["status"], "granted");
            assert_eq!(
                result["leftover_api_key_name"],
                "Prior agent (seren-passwords hosted MCP)"
            );
            assert_eq!(
                result.get("leftover_api_key_id"),
                missing_organization.then(|| json!(old_key_id)).as_ref()
            );
            assert!(result.get("revoked_api_key_id").is_none());
            assert!(
                result["next_step"]
                    .as_str()
                    .unwrap()
                    .contains("matching name alone does not prove ownership")
            );
            assert!(
                !fixture
                    .gateway
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .any(|request| request.method == "DELETE")
            );
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn user_api_key_replacement_only_revokes_identity() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let fixture = HostedFixture::new_for_subject(
            Arc::new(store),
            crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(Uuid::new_v4()),
        )
        .await;
        let record = fixture
            .seed_pending(
                Uuid::new_v4(),
                DelegationPolicyRequestStatus::Applied,
                &fixture.vault_ids,
            )
            .await;
        fixture.mock_identity_revoke(200, false).await;
        let result = fixture.finalize(record.request_id).await;
        assert_eq!(result["status"], "granted");
        assert_eq!(result["replaced_identity_id"], json!(fixture.identity_id));
        assert!(result.get("revoked_api_key_id").is_none());
        let saved = fixture
            .store
            .get_hosted_passwords_agent(fixture.user_id, &fixture.subject.storage_key())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.identity_id, record.agent_identity_id);
        assert!(
            saved.api_key.is_none()
                && saved.api_key_id.is_none()
                && saved.api_key_organization_id.is_none()
        );
        assert!(
            !fixture
                .gateway
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path().contains("api-keys"))
        );
        fixture.gateway.verify().await;
    }

    #[tokio::test]
    async fn replacement_cleanup_uses_configured_identity_endpoint() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let mut fixture = HostedFixture::new(Arc::new(store)).await;
        let previous_key_id = Uuid::new_v4();
        fixture.set_previous_key_id(previous_key_id).await;
        let record = fixture
            .seed_pending(
                Uuid::new_v4(),
                DelegationPolicyRequestStatus::Applied,
                &fixture.vault_ids,
            )
            .await;
        fixture.mint_key().await;
        fixture.mock_key_revoke(previous_key_id, 200).await;
        let passwords = MockServer::start().await;
        fixture.server = crate::server::tests::passwords_test_server_with_endpoint(
            &fixture.gateway.uri(),
            &format!("{}/publishers/seren-passwords", passwords.uri()),
            Some(PasswordsAgentIdentity {
                api_key: Zeroizing::new("wrong-startup-token".into()),
                kem_private: IdentityKemKeypair::generate().private,
            }),
            Some(fixture.store.clone()),
        );
        let revoke_path = format!(
            "/publishers/seren-passwords/identities/{}/revoke",
            fixture.identity_id
        );
        Mock::given(method("POST"))
            .and(path(&revoke_path))
            .and(header("authorization", "Bearer test-key"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"data": {"revoked": true}})),
            )
            .expect(1)
            .mount(&passwords)
            .await;
        let result = fixture.finalize(record.request_id).await;
        assert_eq!(result["status"], "granted");
        assert_eq!(result["revoked_api_key_id"], json!(previous_key_id));
        assert!(result.get("leftover_identity_id").is_none());
        assert!(
            fixture
                .gateway
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.url.path() != revoke_path)
        );
        passwords.verify().await;
        fixture.gateway.verify().await;
    }

    fn gateway_posted(requests: &[wiremock::Request]) -> bool {
        requests
            .iter()
            .any(|request| request.method == "POST" || request.method == "DELETE")
    }

    impl HostedFixture {
        /// Mounts the delegation create call and returns the record it answered with.
        async fn mock_create_unsuperseded(
            &self,
        ) -> Arc<std::sync::Mutex<Option<seren::DelegationPolicyRequestView>>> {
            self.mock_create(None, 200, false).await
        }

        async fn mock_create(
            &self,
            supersedes_request_id: Option<Uuid>,
            status: u16,
            envelope: bool,
        ) -> Arc<std::sync::Mutex<Option<seren::DelegationPolicyRequestView>>> {
            Mock::given(method("GET")).and(path("/organizations"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [{
                    "id": Uuid::new_v4(), "name": "Synthetic organization", "slug": "synthetic", "is_personal": true,
                    "created_by": self.user_id, "created_at": "2026-10-25T00:00:00Z", "updated_at": "2026-10-25T00:00:00Z"
                }]}))).expect(1).mount(&self.gateway).await;
            let user_id = self.user_id;
            let record_slot = Arc::new(std::sync::Mutex::new(None));
            let response_record = record_slot.clone();
            Mock::given(method("POST")).and(path("/publishers/seren-passwords/delegations"))
                .respond_with(move |request: &wiremock::Request| {
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    assert_eq!(body.get("supersedes_request_id").unwrap_or(&Value::Null), &json!(supersedes_request_id));
                    if status != 200 {
                        let error = json!({"error": "replacement rejected"});
                        return if envelope {
                            ResponseTemplate::new(200).set_body_json(json!({"data": {"status": status, "body": error}}))
                        } else {
                            ResponseTemplate::new(status).set_body_json(error)
                        };
                    }
                    let mut record = super::tests::sample_policy_request();
                    record.request_id = serde_json::from_value(body["request_id"].clone()).unwrap();
                    record.requester_user_id = user_id;
                    record.agent_kem_public = body["agent_kem_public"].as_str().unwrap().into();
                    record.agent_signing_public = body["agent_signing_public"].as_str().unwrap().into();
                    record.expires_at = jiff::Timestamp::now().checked_add(jiff::SignedDuration::from_hours(1)).unwrap();
                    let wire = json!({"data": {"request": record, "participant_capabilities": [{
                        "participant_id": Uuid::new_v4(), "role": "owner", "stage": 0, "participant_capability": "synthetic-consent-capability"
                    }]}});
                    *response_record.lock().unwrap() = Some(record);
                    ResponseTemplate::new(200).set_body_json(wire)
                }).expect(1).mount(&self.gateway).await;
            record_slot
        }

        async fn pending_snapshot(&self) -> Option<Value> {
            sqlx::query_scalar("SELECT to_jsonb(request) FROM mcp_oauth.hosted_passwords_agent_requests request WHERE user_id = $1 AND credential_subject = $2")
                .bind(self.user_id).bind(self.subject.storage_key()).fetch_optional(self.store.pool()).await.unwrap()
        }
    }

    async fn failed_forced_replacement_preserves_pending(status: u16) {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for envelope in [false, true] {
            for subject in [
                crate::oauth::store::HostedPasswordsCredentialSubject::User,
                crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(Uuid::new_v4()),
            ] {
                let fixture = HostedFixture::new_for_subject(store.clone(), subject).await;
                let grant_before = fixture.snapshot().await;
                let mut record = fixture
                    .seed_pending(
                        fixture.identity_id,
                        DelegationPolicyRequestStatus::Pending,
                        &fixture.vault_ids,
                    )
                    .await;
                let pending_before = fixture.pending_snapshot().await.unwrap();
                fixture
                    .mock_create(Some(record.request_id), status, envelope)
                    .await;
                let error = fixture
                    .server
                    .passwords_request_access(
                        Parameters(PasswordsRequestAccessParams {
                            display_name: None,
                            force: Some(true),
                        }),
                        fixture.extensions(),
                    )
                    .await
                    .unwrap_err();
                assert!(error.message.contains(&status.to_string()), "{error}");
                // The entire encrypted row, including expiry and capability, survives.
                assert_eq!(fixture.pending_snapshot().await, Some(pending_before));
                assert_eq!(fixture.snapshot().await, grant_before);
                let pending = store
                    .get_pending_hosted_passwords_agent(
                        fixture.user_id,
                        &fixture.subject.storage_key(),
                        record.request_id,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    pending.kem_private.as_str(),
                    BASE64.encode(fixture.kem.private.as_bytes())
                );
                assert_eq!(
                    pending.consent_capability.unwrap().as_str(),
                    "synthetic-consent-capability"
                );
                fixture.gateway.verify().await;
                fixture.gateway.reset().await;

                fixture.mock_policy(&record).await;
                let waiting = fixture.finalize(record.request_id).await;
                assert_eq!(waiting["status"], "pending");
                assert_eq!(waiting["request_id"], json!(record.request_id));
                assert!(
                    waiting["consent_url"]
                        .as_str()
                        .unwrap()
                        .contains("#capability=synthetic-consent-capability")
                );
                fixture.gateway.verify().await;
                fixture.gateway.reset().await;

                record.status = DelegationPolicyRequestStatus::Approved;
                fixture.mock_policy(&record).await;
                assert_eq!(
                    fixture.finalize(record.request_id).await["status"],
                    "approval_finishing"
                );
                fixture.gateway.verify().await;
                fixture.gateway.reset().await;

                record.status = DelegationPolicyRequestStatus::Applied;
                fixture.mock_policy(&record).await;
                if !fixture.subject.is_user_api_key() {
                    fixture.mint_key().await;
                }
                let granted = fixture.finalize(record.request_id).await;
                assert_eq!(granted["status"], "granted");
                assert_eq!(granted["identity_id"], json!(record.agent_identity_id));
                assert!(fixture.pending_snapshot().await.is_none());
                fixture.gateway.verify().await;
            }
        }
    }

    #[tokio::test]
    async fn forced_replacement_409_preserves_pending_status_and_approval() {
        failed_forced_replacement_preserves_pending(409).await;
    }

    #[tokio::test]
    async fn forced_replacement_503_preserves_pending_status_and_approval() {
        failed_forced_replacement_preserves_pending(503).await;
    }

    #[tokio::test]
    async fn forced_replacement_success_replaces_pending_request() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let fixture = HostedFixture::new(Arc::new(store)).await;
        let grant_before = fixture.snapshot().await;
        let earlier = fixture
            .seed_pending(
                fixture.identity_id,
                DelegationPolicyRequestStatus::Pending,
                &fixture.vault_ids,
            )
            .await;
        let created = fixture
            .mock_create(Some(earlier.request_id), 200, false)
            .await;
        let result = fixture.request_access(true).await;
        let record = created.lock().unwrap().take().unwrap();
        assert_eq!(result["status"], "pending");
        assert_eq!(result["request_id"], json!(record.request_id));
        assert_ne!(record.request_id, earlier.request_id);
        assert_eq!(fixture.snapshot().await, grant_before);
        assert!(
            fixture
                .store
                .get_pending_hosted_passwords_agent(fixture.user_id, "user", earlier.request_id,)
                .await
                .unwrap()
                .is_none()
        );
        let pending = fixture
            .store
            .get_pending_hosted_passwords_agent(fixture.user_id, "user", record.request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.kem_public, record.agent_kem_public);
        assert_eq!(pending.signing_public, record.agent_signing_public);
        assert_ne!(
            pending.kem_private.as_str(),
            BASE64.encode(fixture.kem.private.as_bytes())
        );
        assert_eq!(
            pending.consent_capability.unwrap().as_str(),
            "synthetic-consent-capability"
        );
        fixture.gateway.verify().await;
        fixture.gateway.reset().await;
        fixture.mock_policy(&record).await;
        assert_eq!(
            fixture.finalize(record.request_id).await["status"],
            "pending"
        );
        fixture.gateway.verify().await;
    }

    #[tokio::test]
    async fn interrupted_saved_grant_finalization_reuses_its_credential() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for subject in [
            crate::oauth::store::HostedPasswordsCredentialSubject::User,
            crate::oauth::store::HostedPasswordsCredentialSubject::UserApiKey(Uuid::new_v4()),
        ] {
            let fixture = HostedFixture::new_for_subject(store.clone(), subject).await;
            let identity_id = Uuid::new_v4();
            let api_key_id = Uuid::new_v4();
            let record = fixture
                .seed_pending(
                    identity_id,
                    DelegationPolicyRequestStatus::Applied,
                    &fixture.vault_ids,
                )
                .await;
            let vaults = json!(
                fixture
                    .vault_ids
                    .iter()
                    .map(|vault_id| json!({ "vault_id": vault_id }))
                    .collect::<Vec<_>>()
            );
            let api_key = (!fixture.subject.is_user_api_key()).then_some("saved-agent-token");
            // Reproduce the persisted state left by the earlier non-atomic save.
            store
                .upsert_hosted_passwords_agent(HostedPasswordsAgentUpsert {
                    user_id: fixture.user_id,
                    credential_subject: &fixture.subject.storage_key(),
                    identity_id,
                    display_name: &record.agent_display_name,
                    kem_private: &BASE64.encode(fixture.kem.private.as_bytes()),
                    api_key,
                    api_key_id: api_key.map(|_| api_key_id),
                    api_key_organization_id: api_key.map(|_| fixture.organization_id),
                    granted_vaults: &vaults,
                })
                .await
                .unwrap();
            let result = fixture.finalize(record.request_id).await;
            assert_eq!(result["status"], "granted");
            assert_eq!(result["next_step"], REPLACEMENT_CLEANUP_NEXT_STEP);
            let saved = store
                .get_hosted_passwords_agent(fixture.user_id, &fixture.subject.storage_key())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.identity_id, identity_id);
            assert_eq!(saved.api_key.as_ref().map(|key| key.as_str()), api_key);
            assert_eq!(saved.api_key_id, api_key.map(|_| api_key_id));
            assert_eq!(saved.granted_vaults, vaults);
            assert!(fixture.pending_snapshot().await.is_none());
            assert!(!gateway_posted(
                &fixture.gateway.received_requests().await.unwrap()
            ));
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn approved_but_unapplied_request_saves_and_revokes_nothing() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for call in ["grant_status", "request_access", "forced_request_access"] {
            let fixture = HostedFixture::new(store.clone()).await;
            let before = fixture.snapshot().await;
            let record = fixture
                .seed_pending(
                    Uuid::new_v4(),
                    DelegationPolicyRequestStatus::Approved,
                    &fixture.vault_ids,
                )
                .await;
            let result = match call {
                "grant_status" => fixture.finalize(record.request_id).await,
                "request_access" => fixture.request_access(false).await,
                _ => fixture.request_access(true).await,
            };
            assert_eq!(result["status"], "approval_finishing", "{call}");
            assert_eq!(result["request_id"], json!(record.request_id));
            assert_eq!(result["next_step"], APPROVAL_FINISHING_NEXT_STEP);
            assert!(result.get("identity_id").is_none());
            assert_eq!(fixture.snapshot().await, before);
            assert_eq!(
                store
                    .get_pending_hosted_passwords_agent_for_subject(fixture.user_id, "user")
                    .await
                    .unwrap()
                    .unwrap()
                    .request_id,
                record.request_id
            );
            assert!(!gateway_posted(
                &fixture.gateway.received_requests().await.unwrap()
            ));
            fixture.gateway.verify().await;
        }
    }

    #[tokio::test]
    async fn request_access_finalizes_an_applied_request_first() {
        if !integration_tests_enabled() {
            eprintln!("skipping hosted grant integration test");
            return;
        }
        let (_container, store) = test_token_store().await;
        let store = Arc::new(store);
        for force in [false, true] {
            let mut fixture = HostedFixture::new(store.clone()).await;
            let previous_key_id = Uuid::new_v4();
            fixture.set_previous_key_id(previous_key_id).await;
            let approved_identity = Uuid::new_v4();
            let record = fixture
                .seed_pending(
                    approved_identity,
                    DelegationPolicyRequestStatus::Applied,
                    &fixture.vault_ids,
                )
                .await;
            fixture.mint_key().await;
            fixture.mock_identity_revoke(200, false).await;
            fixture.mock_key_revoke(previous_key_id, 200).await;
            let created = if force {
                Some(fixture.mock_create_unsuperseded().await)
            } else {
                None
            };
            let result = fixture.request_access(force).await;
            let granted = if force {
                assert_eq!(result["status"], "pending");
                assert!(
                    result["consent_url"]
                        .as_str()
                        .unwrap()
                        .contains("/grant#capability=")
                );
                &result["finalized_request"]
            } else {
                &result
            };
            assert_eq!(granted["status"], "granted");
            assert_eq!(granted["request_id"], json!(record.request_id));
            assert_eq!(granted["identity_id"], json!(approved_identity));
            assert_eq!(granted["replaced_identity_id"], json!(fixture.identity_id));
            let saved = store
                .get_hosted_passwords_agent(fixture.user_id, "user")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.identity_id, approved_identity);
            assert_eq!(saved.api_key.unwrap().as_str(), "new-agent-token");
            let pending = store
                .get_pending_hosted_passwords_agent_for_subject(fixture.user_id, "user")
                .await
                .unwrap();
            fixture.gateway.verify().await;
            fixture.gateway.reset().await;

            // The finalized grant still works, including while a forced
            // replacement waits for approval.
            if let Some(created) = created {
                let replacement = created.lock().unwrap().take().unwrap();
                assert_eq!(pending.unwrap().request_id, replacement.request_id);
                fixture.mock_policy(&replacement).await;
            } else {
                assert!(pending.is_none());
            }
            fixture.identity_id = approved_identity;
            fixture
                .mock_access_as(
                    "Bearer new-agent-token",
                    200,
                    200,
                    &fixture.vault_ids,
                    false,
                )
                .await;
            let check = fixture.request_access(false).await;
            assert_eq!(check["status"], "already_granted");
            assert_eq!(check["access"], "full");
            assert_eq!(check["identity_id"], json!(approved_identity));
            assert!(!gateway_posted(
                &fixture.gateway.received_requests().await.unwrap()
            ));
            fixture.gateway.verify().await;
        }
    }
}

#[cfg(test)]
mod local_delegation_approval_tests {
    use super::*;
    use serde_json::{Value, json};
    use seren_secrets_crypto::keys::IdentitySigningPublicKey;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn participant_context(
        agent_kem_public: &IdentityKemPublicKey,
        agent_identity_id: Uuid,
    ) -> seren::DelegationPolicyParticipantContextView {
        let expires_at: jiff::Timestamp = "2035-01-01T00:00:00Z".parse().unwrap();
        seren::DelegationPolicyParticipantContextView {
            actor_identity_id: Uuid::new_v4(),
            actor_organization_id: Uuid::new_v4(),
            actor_user_id: Uuid::new_v4(),
            agent_display_name: "Synthetic Employee".to_string(),
            agent_identity_id,
            agent_kem_fingerprint: BASE64.encode([1u8; 32]),
            agent_kem_public: BASE64.encode(agent_kem_public.as_bytes()),
            agent_signing_fingerprint: BASE64.encode([2u8; 32]),
            agent_signing_public: BASE64.encode([3u8; 32]),
            agent_target_kind: seren::DelegationAgentTargetKind::Existing,
            allowed_access_levels: vec![seren::AccessLevel::Read],
            deployment_id: Some(Uuid::new_v4()),
            deployment_revision_id: Some(Uuid::new_v4()),
            destination_organization_id: Uuid::new_v4(),
            expires_at,
            grant_expires_at: None,
            nonce: "n".repeat(32),
            participant: seren::DelegationPolicyParticipantView {
                actor_identity_id: None,
                actor_organization_id: None,
                actor_user_id: None,
                allowed_vault_ids: Vec::new(),
                can_revoke: false,
                contribution_id: None,
                decided_at: None,
                environment_names: vec!["OPENAI_API_KEY".to_string()],
                expected_identity_id: None,
                expected_organization_id: None,
                expected_user_id: None,
                field_groups: Vec::new(),
                metadata_only: false,
                participant_id: Uuid::new_v4(),
                role: "owner".to_string(),
                stage: 0,
                status: seren::DelegationParticipantStatus::Pending,
            },
            progress: seren::DelegationPolicyProgress {
                active_participants: 1,
                approved_participants: 0,
                granted_vaults: 0,
                mapped_fields: 0,
                requested_fields: 1,
                stages: Vec::new(),
            },
            recorded_contribution: None,
            request_id: Uuid::new_v4(),
            requested_fields: vec![seren::DelegationRequestedField {
                environment_name: "OPENAI_API_KEY".to_string(),
                field_group: None,
                binding_target: None,
                description: None,
                display_label: None,
                format_hint: None,
                help: None,
                label: None,
                reference_hint: None,
                secret: None,
                selection_constraint: None,
                source: Some(seren::DelegationRequestedFieldSource::ModelConnection),
            }],
            result_id: Uuid::new_v4(),
            scope_kind: seren::DelegationPolicyScopeKind::SecretFields,
            vault_provisioning: None,
        }
    }

    fn approved_view(context: &seren::DelegationPolicyParticipantContextView) -> Value {
        let view = seren::DelegationPolicyRequestView {
            agent_display_name: context.agent_display_name.clone(),
            agent_identity_id: context.agent_identity_id,
            agent_kem_fingerprint: context.agent_kem_fingerprint.clone(),
            agent_kem_public: context.agent_kem_public.clone(),
            agent_signing_fingerprint: context.agent_signing_fingerprint.clone(),
            agent_signing_public: context.agent_signing_public.clone(),
            agent_target_kind: seren::DelegationAgentTargetKind::Existing,
            allowed_access_levels: vec![seren::AccessLevel::Read],
            applied_at: None,
            applied_deployment_revision_id: None,
            created_at: context.expires_at,
            decided_at: Some(context.expires_at),
            deployment_id: context.deployment_id,
            deployment_revision_id: context.deployment_revision_id,
            destination_organization_id: context.destination_organization_id,
            effective_mapping: Vec::new(),
            effective_vault_access: Vec::new(),
            events: Vec::new(),
            expires_at: context.expires_at,
            grant_expires_at: None,
            nonce: context.nonce.clone(),
            participants: Vec::new(),
            policy: seren::DelegationApprovalPolicy {
                allow_cross_organization: None,
                allow_same_principal_across_roles: None,
                stages: Vec::new(),
            },
            progress: context.progress.clone(),
            request_id: context.request_id,
            requested_fields: context.requested_fields.clone(),
            requester_identity_id: Uuid::new_v4(),
            requester_user_id: Uuid::new_v4(),
            result_id: context.result_id,
            scope_kind: seren::DelegationPolicyScopeKind::SecretFields,
            status: seren::DelegationPolicyRequestStatus::Approved,
            supersedes_request_id: None,
            completion: None,
            vault_provisioning: None,
        };
        json!({ "data": view })
    }

    /// Stand-in for the Passwords verifier: it rebuilds the canonical bytes
    /// from the draft it receives, optionally with a different nonce.
    struct SigningPayload {
        context: seren::DelegationPolicyParticipantContextView,
        alter_nonce: bool,
    }

    impl Respond for SigningPayload {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let draft: seren::DelegationContributionDraft = request.body_json().unwrap();
            let mut context = self.context.clone();
            if self.alter_nonce {
                context.nonce = "m".repeat(32);
            }
            let payload = agent_delegation_policy::agent_delegation_contribution_payload(
                delegation_contribution(&context, &draft).unwrap(),
            )
            .unwrap();
            ResponseTemplate::new(200).set_body_json(json!({"data": {
                "payload_b64": BASE64.encode(&payload),
                "payload_sha256_b64": BASE64.encode(<sha2::Sha256 as sha2::Digest>::digest(&payload)),
            }}))
        }
    }

    /// Stand-in for the Passwords contribution route: it accepts only a
    /// signature by the user's key over the canonical payload.
    struct Contribute {
        context: seren::DelegationPolicyParticipantContextView,
        signing_public: IdentitySigningPublicKey,
    }

    impl Respond for Contribute {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let submit: seren::SubmitDelegationContributionRequest = request.body_json().unwrap();
            let draft = seren::DelegationContributionDraft {
                acknowledged_destination_organization_id: submit
                    .acknowledged_destination_organization_id,
                contribution_id: submit.contribution_id,
                decision: submit.decision,
                mappings: submit.mappings,
                participant_capability: submit.participant_capability,
                vault_grants: submit.vault_grants,
                vault_provisioning: submit.vault_provisioning,
            };
            let payload = agent_delegation_policy::agent_delegation_contribution_payload(
                delegation_contribution(&self.context, &draft).unwrap(),
            )
            .unwrap();
            let signature = BASE64.decode(&submit.contribution_signature).unwrap();
            match seren_secrets_crypto::signing::verify(&self.signing_public, &payload, &signature)
            {
                Ok(()) => ResponseTemplate::new(200).set_body_json(approved_view(&self.context)),
                Err(_) => ResponseTemplate::new(400),
            }
        }
    }

    #[tokio::test]
    async fn vault_setups_and_other_deployments_do_not_redeem_the_launch_link() {
        let organization_id = Uuid::new_v4();
        let deployment_id = Uuid::new_v4();
        let setup_id = Uuid::new_v4();
        let user = IdentityKemKeypair::generate();
        let signing = IdentitySigningKeypair::generate();
        let choice = DelegationFieldChoice {
            environment_name: "API_KEY".into(),
            vault_id: Uuid::new_v4(),
            item_id: Uuid::new_v4(),
            field: "api_key".into(),
        };
        let provisioning = json!({
            "kind": "vault_provisioning",
            "proposal_id": Uuid::new_v4(),
            "binding": {"keys": ["reports"], "vault_count": 1, "payload_digest": "a".repeat(64)}
        });
        for (deployment, target, expected) in [
            (deployment_id, provisioning, "launch link"),
            (
                deployment_id,
                json!({"kind": "vault_read_access"}),
                "launch link",
            ),
            (
                Uuid::new_v4(),
                json!({"kind": "base_manifest"}),
                "selected Employee",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!(
                    "/organizations/{organization_id}/managed-agent-secrets/setups/{setup_id}"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                    "setup_id": setup_id,
                    "deployment_id": deployment,
                    "target": target
                }})))
                .expect(1)
                .mount(&server)
                .await;
            let client = seren::Client::new(&server.uri()).unwrap();
            let error = approve_deployment_setup_locally(
                &client,
                &user.private,
                &signing.private,
                organization_id,
                deployment_id,
                setup_id,
                std::slice::from_ref(&choice),
            )
            .await
            .unwrap_err();
            assert!(error.message.contains(expected), "{error:?}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    fn approval_target(
        context: &seren::DelegationPolicyParticipantContextView,
    ) -> LocalApprovalTarget {
        LocalApprovalTarget {
            setup_id: context.request_id,
            organization_id: context.destination_organization_id,
            deployment_id: context.deployment_id.unwrap(),
            revision_id: context.deployment_revision_id.unwrap(),
            participant_id: context.participant.participant_id,
            agent_identity_id: context.agent_identity_id,
        }
    }

    #[tokio::test]
    async fn unsupported_contributions_stop_at_participant_context() {
        let user = IdentityKemKeypair::generate();
        let signing = IdentitySigningKeypair::generate();
        let agent = IdentityKemKeypair::generate();
        let context = participant_context(&agent.public, Uuid::new_v4());
        let target = approval_target(&context);
        let binding = json!({
            "keys": ["reports"],
            "vault_count": 1,
            "payload_digest": "a".repeat(64)
        });
        let mut provisioning = json!(context);
        provisioning["scope_kind"] = json!("vault_access");
        provisioning["requested_fields"] = json!([]);
        provisioning["vault_provisioning"] = binding.clone();
        let mut resume = json!(context);
        resume["recorded_contribution"] = json!({
            "contribution_id": Uuid::new_v4(),
            "decision": "approve",
            "mappings": [],
            "vault_grants": [],
            "vault_provisioning": {
                "binding": binding,
                "grant_lifetime": "until_revoked",
                "provisioned_vaults": [{"key": "reports", "vault_id": Uuid::new_v4(), "adopted": false}]
            }
        });
        let mut browser = json!(context);
        browser["requested_fields"][0]["source"] = json!("browser_use");
        let mut inconsistent = json!(context);
        inconsistent["vault_provisioning"] = binding;
        for data in [provisioning, inconsistent, resume, browser] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(
                    "/publishers/seren-passwords/delegations/participant-context",
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": data })))
                .expect(1)
                .mount(&server)
                .await;
            let client = seren::Client::new(&server.uri()).unwrap();
            let error = approve_delegation_contribution(
                &client,
                &user.private,
                &signing.private,
                "synthetic-capability",
                &target,
                &[],
            )
            .await
            .unwrap_err();
            assert!(error.message.contains("fresh launch link"), "{error:?}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn local_approval_signs_the_server_payload_and_refuses_a_different_one() {
        for alter_nonce in [false, true] {
            let passwords = MockServer::start().await;
            let user_kem = IdentityKemKeypair::generate();
            let user_signing = IdentitySigningKeypair::generate();
            let agent_kem = IdentityKemKeypair::generate();
            let agent_identity_id = Uuid::new_v4();
            let vault_id = Uuid::new_v4();
            let item_id = Uuid::new_v4();
            let vault_key = generate_vault_key();
            let content_key = seren_secrets_crypto::protocol::item::generate_item_content_key();
            let context = participant_context(&agent_kem.public, agent_identity_id);
            let capability = "synthetic-participant-capability";

            Mock::given(method("POST"))
                .and(path(
                    "/publishers/seren-passwords/delegations/participant-context",
                ))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "data": context.clone() })),
                )
                .expect(1)
                .mount(&passwords)
                .await;
            Mock::given(method("GET"))
                .and(path("/publishers/seren-passwords/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                    "vaults": [{
                        "vault_id": vault_id,
                        "name_ciphertext": BASE64.encode(encrypt_vault_name(&vault_key, vault_id.as_bytes(), "Keys")),
                        "wrapped_vault_key": BASE64.encode(wrap_vault_key_for_identity(&vault_key, &user_kem.public)),
                        "created_at": "2026-11-01T00:00:00Z",
                        "updated_at": "2026-11-01T00:00:00Z",
                        "created_by_user_id": Uuid::new_v4(),
                        "key_rotation_state": "idle",
                        "owner_kind": "user",
                        "requires_approval": "never",
                    }],
                    "item_overviews": [],
                    "memberships": [],
                    "foreign_memberships": [],
                    "identities": [],
                    "server_time": "2026-11-01T00:00:00Z",
                }})))
                .mount(&passwords)
                .await;
            Mock::given(method("GET"))
                .and(path(format!(
                    "/publishers/seren-passwords/vaults/{vault_id}/items/{item_id}"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                    "item_id": item_id,
                    "vault_id": vault_id,
                    "content_ciphertext": "",
                    "content_key_wrap": BASE64.encode(wrap_item_content_key(&vault_key, item_id.as_bytes(), &content_key)),
                    "metadata_ciphertext": "",
                    "title_ciphertext": "",
                    "title_blind_index": "",
                    "created_at": "2026-11-01T00:00:00Z",
                    "updated_at": "2026-11-01T00:00:00Z",
                }})))
                .mount(&passwords)
                .await;
            Mock::given(method("POST"))
                .and(path(
                    "/publishers/seren-passwords/delegations/signing-payload",
                ))
                .respond_with(SigningPayload {
                    context: context.clone(),
                    alter_nonce,
                })
                .expect(1)
                .mount(&passwords)
                .await;
            Mock::given(method("POST"))
                .and(path(
                    "/publishers/seren-passwords/delegations/contributions",
                ))
                .respond_with(Contribute {
                    context: context.clone(),
                    signing_public: user_signing.public,
                })
                .expect(if alter_nonce { 0 } else { 1 })
                .mount(&passwords)
                .await;

            let client = seren::Client::new(&passwords.uri()).unwrap();
            let choices = [DelegationFieldChoice {
                environment_name: "OPENAI_API_KEY".into(),
                vault_id,
                item_id,
                field: "api_key".into(),
            }];
            let result = approve_delegation_contribution(
                &client,
                &user_kem.private,
                &user_signing.private,
                capability,
                &approval_target(&context),
                &choices,
            )
            .await;

            if alter_nonce {
                let error = result.unwrap_err();
                assert!(
                    error.message.contains("contribution was not signed"),
                    "{error:?}"
                );
            } else {
                let view = result.unwrap();
                assert_eq!(view.status, seren::DelegationPolicyRequestStatus::Approved);
                let requests = passwords.received_requests().await.unwrap();
                let submitted: seren::SubmitDelegationContributionRequest = requests
                    .iter()
                    .find(|request| request.url.path().ends_with("/delegations/contributions"))
                    .unwrap()
                    .body_json()
                    .unwrap();
                assert_eq!(submitted.participant_capability, capability);
                assert!(submitted.vault_provisioning.is_none());
                let mut recorded = seren::DelegationRecordedContribution {
                    contribution_id: submitted.contribution_id,
                    decision: submitted.decision,
                    mappings: submitted.mappings.clone(),
                    vault_grants: submitted.vault_grants.clone(),
                    vault_provisioning: None,
                };
                let fields = &context.requested_fields;
                assert!(matches_recorded_approval(&recorded, &choices, fields));
                recorded.mappings[0].item_id = Uuid::new_v4();
                assert!(!matches_recorded_approval(&recorded, &choices, fields));
                recorded.mappings[0].item_id = item_id;
                recorded.vault_grants[0].access_level = seren::AccessLevel::Write;
                assert!(!matches_recorded_approval(&recorded, &choices, fields));
                assert_eq!(submitted.vault_grants.len(), 1);
                assert_eq!(
                    submitted.vault_grants[0].access_level,
                    seren::AccessLevel::Read
                );
                // The Employee can open the item key sealed to its own KEM key.
                let wrap = BASE64.decode(&submitted.mappings[0].item_key_wrap).unwrap();
                let opened = seren_secrets_crypto::kem::unseal(&agent_kem.private, &wrap).unwrap();
                assert_eq!(opened.as_slice(), content_key.as_bytes());
            }
            passwords.verify().await;
        }
    }
}
