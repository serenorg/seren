# Changelog

Changes to Seren are documented in this file.

## [0.21.0] - 2026-12-23

### Added

- MCP `list_publisher_models` and `set_publisher_models` let an organization read and replace the models its pay-per-use API publisher offers, with each model's prices per million tokens, token limits, features, and whether it is live or still being checked.
- MCP `update_publisher_pricing` can select a publisher's pricing model and set model-specific usage prices with `pricing_model` and `usage_pricing`.
- MCP `update_seren_agent_template_model` can put an Employee's hires on a Seren Models model, optionally held to one of its listed providers, with `seren_models` and `model_provider`. `get_seren_agent_template_model` reports the provider when one is set.
- MCP `create_seren_agent_template_draft` creates an unpublished draft Employee, `check_seren_agent_template_bundle` checks an uploaded bundle against the release rules without publishing it, and `generate_seren_agent_template_avatar` generates an Employee's full-length picture or a new look.
- MCP `list_seren_agent_template_files` and `get_seren_agent_template_file` let an Owner read the files and release settings of their own Employee.
- MCP `create_seren_agent_build_order`, `get_seren_agent_build_order`, and `request_seren_agent_build_refund` let an organization pay Seren to build an Employee, follow the build, and request a refund. `transfer_seren_agent_template` offers an Employee to another organization.
- The hosted Employee MCP server returns pictures in an Employee's reply as image content when they come from an approved picture host.
- An Employee's profile accepts a `standing_reminder` of up to 300 characters through MCP `update_seren_agent_template_profile`, the CLI profile request file, and the Rust SDK.

### Changed

- A publisher no longer needs a wallet. Omit `wallet_address` and `wallet_network_id` from MCP `create_publisher` or `seren agent create-publisher` to be paid in SerenBucks only, or provide both together to receive on-chain payments.
- **Breaking:** Rust SDK `CreatePublisherRequest::wallet_address` and `wallet_network_id` are now optional. Wrap existing values in `Some`.
- **Breaking:** Rust SDK `SetManagedAgentTemplateModel::model_id` is now optional and the request gains `seren_models`; `ManagedAgentTemplateLlmConnection::SerenModels` gains `model_provider`. Wrap an existing model ID in `Some`, set `seren_models` to `None`, and add `model_provider` to matches on the variant.
- **Breaking:** Rust SDK `Client::list_organization_managed_agent_templates` takes `include_drafts` and `include_archived`. Pass `None` for both to keep the earlier listing.
- **Breaking:** Rust SDK `Client::export_seller_analytics` takes the `ExportSellerAnalyticsReport` enum by value instead of a `SellerExportReport` reference. Replace report names with the `Visits`, `Statement`, and `Customers` variants.
- **Breaking:** Rust SDK `TemplateAccessChange::BrowserChanged` carries optional `before` and `after` settings because an Employee can be released without a browser, and `HeldReleaseReason` gains `SourceProposal`. Handle absent browser settings and add the variant to exhaustive matches.
- **Breaking:** Rust SDK `PublishManagedAgentTemplateReleaseRequest` gains `base_revision`, both `CreateManagedAgentReleaseSourceRequest` variants gain `files_withheld_templates`, `proposes_only_templates`, and `first_release_approved_templates`, `CreateOAuthProviderRequest` gains `userinfo_name_path`, and `UserOAuthConnectionResponse` gains `account_name`. Add these fields where the types are built field by field.

### Fixed

- MCP `list_organization_seren_agent_templates` includes an Owner's unlisted drafts, with each Employee's listing preference, review state, and any rejection reason.
- MCP `generate_seren_agent_template_avatar` waits for picture generation to finish instead of timing out early.
- The Rust SDK builds for WebAssembly again.
- The Rust SDK preserves an Employee deployment's guardrails and the latest run codes in an Owner's problem list.

## [0.20.0] - 2026-12-02

### Added

- MCP tools let an organization list its own publishers, delete a publisher, and read a publisher's earnings.
- MCP tools let an Owner reorder or remove an Employee's live intro videos, read, set, and detach the Owner model credentials an Employee uses, preview and publish an Employee from a managed deployment, and list problems across hires of the Owner's Employees.
- MCP `get_organization_analytics_sponsor_funnel` reads the hire funnel counts for a company's Employee link.
- An Employee's picture can be uploaded from a Seren Storage object.
- The hosted Employee MCP server can hire an Employee through a company's link: pass `sponsor` and omit `hire_name`.
- Organization OAuth providers accept connection-specific settings, including `connection_api_base`, `default_access_token_ttl_seconds`, and the `form_token_client_auth` token revocation mode.

### Changed

- Held Employee releases and Employee publishing now point to Seren Studio instead of the Console.

### Fixed

- The Windows binary `seren-x86_64-pc-windows-msvc.exe` is now code signed by SerenAI Software, Inc, so Windows Smart App Control no longer blocks it. Earlier Windows binaries stay unsigned; download this release or a later one.
- A browser that opens the hosted MCP server's `/mcp` or `/employees/{slug}` address is redirected to the Employee's page on serendb.com instead of receiving an authentication error.

## [0.18.0] - 2026-11-28

### Added

- CLI seller analytics commands report products, statements, customers, and visits, with report filters and CSV export. Platform admins can inspect seller reports and the growth sellers report through `seren admin`.
- MCP tools expose seller and platform-admin analytics reports, including statements, customers, visits, products, and growth sellers.
- `seren auth login` offers to install official Seren skills for supported coding agents. MCP clients can discover and read the official skills through resources and prompts.

### Fixed

- The Rust SDK preserves unavailable customer retention values as `None` instead of losing the distinction between unavailable and zero retention.

## [0.17.0] - 2026-11-28

### Changed

- **Breaking:** Rust SDK `Client::new` now returns `Result<Client, reqwest::Error>` because building its HTTP client can fail. Propagate the error with `?` or handle it explicitly. `Client::new_with_client`, which takes a configured HTTP client, still returns a client directly.
- **Breaking:** SDK timestamp fields now use Jiff 1. Update any direct `jiff` dependency to version 1 when passing timestamps into or out of the SDK. Generated JSON Schemas still describe timestamps as `date-time` strings.
- Updated workspace dependencies, including Progenitor 0.17, `rmcp` 3.12, `jsonwebtoken` 12, and `jiff-sqlx` 1. The SDK's re-exported `Error`, `ResponseValue`, and `ByteStream` now come from `progenitor-client` 0.17.

## [0.16.2] - 2026-11-27

### Added

- MCP `get_organization_earnings` reports what an organization has earned from the Employees and add-ons it sells, including amounts available to collect, pending, and paid out.
- The Rust SDK adds Employee operations for bulk lifecycle changes, failed-task retries, approved actions, browser site access, and support cards, plus Owner operations for Grok sign-in, per-Employee Owner model credentials, model grants shared by every Employer, and Owner guidance.

### Changed

- Interactive publication through MCP `publish_seren_agent_template_release` now uses a signed-in Owner or Admin of the publishing organization. Run `seren auth login` before releasing interactively. Move automation using a `managed-agent-template:publish` API key to an approved release source.
- **Breaking:** `ManagedAgentOwnerView` requires `owned_by_caller`, and `OwnerModelGrant::employer_organization_id` is now optional; `None` marks the grant shared by every Employer without their own. Supply `owned_by_caller` from the API in struct literals and fixtures, and handle a missing Employer organization when reading grants.
- **Breaking:** `ManagedProviderKeyCredential` is now an enum of a provider API key or a Grok subscription sign-in. Move the former fields into `ManagedProviderApiKeyCredential` and wrap it in `ManagedProviderKeyCredential::ProviderApiKeyCredential`.
- **Breaking:** `TemplateAccessChange` gains `StorePasswordRulesChanged` and `Other(UnknownTemplateAccessChange)`, and `ManagedSecretsApplyTarget` gains `VaultReadAccess`. Add these variants to exhaustive matches.

### Removed

- **Breaking:** The SDK no longer exposes `seren_agent_create_guest_session` or its `CreateGuestSessionRequest` and `GuestSessionResponse` types. Remove calls to that operation when upgrading.

### Fixed

- Employee MCP task calls return the Employee's reply and attached files when the run fails after replying, together with the failure message.
- CLI and MCP held-release reviews describe store password rule changes. The SDK preserves unfamiliar access-change kinds so callers can surface them; `seren agent managed-held-releases approve` requires `--fingerprint` when it cannot describe a change. An approval whose response cannot be fully decoded is reported as approved with a warning.
- The CLI and MCP explain that vault read-access Seren Passwords setups finish in Seren Passwords and need no apply call.
- MCP `update_publisher_pricing` accepts `organization_id` and works with a sign-in as well as an organization API key. Without `organization_id` it uses the caller's only organization, and it requires the field when the caller belongs to several organizations.

## [0.16.1] - 2026-11-25

### Added

- The [repository release guide](docs/release-an-employee.md) covers release sources, release keys, interactive releases, held-release approval, and `requirements_txt` in deployment defaults. It includes GitHub Actions, GitLab, and CircleCI examples.

### Fixed

- CLI Employee bundles include a top-level `.skills/` directory. Other hidden entries, and hidden entries inside `.skills/`, remain excluded.

## [0.16.0] - 2026-11-25

### Added

- `seren agent managed-release-pass` obtains a short-lived release pass from a signed CI run (GitHub Actions, GitLab, or CircleCI), an organization release key, or a browser sign-in session. `seren agent managed-release` packages and uploads a folder, then publishes the release or reports that it is held for approval. The bundle excludes the selected settings file when it is inside the folder.
- `seren agent managed-release-sources` approves, edits, and revokes release sources and creates release keys. `seren agent managed-held-releases` lists, approves, and refuses held releases. Approval without `--fingerprint` shows the pending changes and asks for confirmation on an interactive terminal; scripts must pass the fingerprint they reviewed.
- MCP manages approved signed-run release sources and lists, approves, and refuses held releases. Held-release approval requires the `changes_fingerprint` shown to the Owner or Admin.
- The Rust SDK exposes the release source, release pass, held-release, and account notice subscription APIs.

### Security

- Hosted MCP no longer accepts stored upstream sign-in tokens or hosted Seren Passwords credentials that are unencrypted or that no key in `OAUTH_TOKEN_ENCRYPTION_KEYS` opens; affected users must sign in again. At startup, each replica rewrites values stored under an older key with the first key and deletes rows it cannot open, logging counts as `stored_token_key_sweep`. When replacing a key, list the new key first and keep the old key until the sweeps report no values under it.
- A hosted MCP migration drops the unused `mcp_oauth.mcp_sessions` table, which held unencrypted access tokens.

## [0.15.0] - 2026-11-24

### Added

- Employee Owners can run their Employees on their own model keys or ChatGPT plan. The CLI previews, creates, and applies model credential proposals, and the CLI and MCP start ChatGPT sign-in, choose the Seren Private Model and backup models that hires run, grant Employers use of the Owner's credentials with daily and monthly caps, set the Owner's monthly budget, and report Owner-funded spend.
- `seren agent managed-passwords-approve` and the local MCP `approve_seren_agent_passwords_setup` tool approve a Seren Passwords setup with an unlocked vault instead of the launch link, signing only the approval built locally. Hosted MCP directs Owners to the launch link.

### Security

- The hosted MCP `/revoke` endpoint accepts MCP access tokens and ends that token's session, including its refresh token, without signing out the user's other sessions. It refuses to revoke a token issued to a different `client_id` than the request names. Other replicas can accept a revoked token for up to 60 seconds from their lookup cache.

## [0.14.0] - 2026-11-23

### Added

- MCP event tools let an Employee's Owner draft, preview, publish, change, and cancel events for Employers, with optional Google Meet, Microsoft Teams, or Zoom meetings, and list Employers who agreed to share their contact details for private events. These tools require the publishing organization's built-in Owner.
- MCP can preview and create model credential proposals for an Owner's own model credentials, including ordered provider keys and ChatGPT sign-in. Provider keys are entered in Seren Passwords, and a ChatGPT sign-in or a change that needs no new keys applies without a Passwords setup.
- MCP `deploy_seren_agent` accepts `llm_connection`, and `update_seren_agent_deployment` accepts `llm_connection` and `clear_llm_connection`.
- The Rust SDK adds Employee event, Owner model funding, ChatGPT sign-in, and model Responses API operations.

### Changed

- **Breaking:** The refreshed Rust SDK requires `terms_version` in `SignupRequest` and `AgentRegisterRequest`, `model_paid_by_owner` in `HireSpendLimits`, `free_to_hirer` in `ManagedAgentTemplateCatalogFacts`, and `upstream_cost_unit_price` in `PricingConfigResponse`. Populate these fields from the corresponding API values in requests, struct literals, and fixtures.
- **Breaking:** `ManagedModelCredentialAuthMethod` gains a `ProviderKey` variant with provider details and loses `Copy` and `PartialEq`. Handle the new variant, borrow or clone values, and compare the relevant fields explicitly.
- **Breaking:** `SetManagedAgentRunFee::run_fee_atomic` is now optional. Set exactly one of `run_fee_atomic` and `run_fee_percent`. Replace `ManagedCodexFallback` with `ManagedOwnerModelFallback`.

## [0.13.2] - 2026-11-19

### Fixed

- Hosted MCP sign-in for an Employee's own MCP address (`/employees/{slug}`) advertises that address as the protected resource and accepts access tokens issued for it.

## [0.13.1] - 2026-11-18

### Added

- MCP `create_publisher` and `update_publisher` accept `passthrough_header_value_format` to format forwarded header values, such as `Bearer ...`. On update, omit it to keep the current formats or pass an empty map to clear them.
- MCP publisher pricing controls: `create_publisher` sets `markup_multiplier`, `minimum_balance`, `low_balance_threshold`, and `grace_period_minutes`, and `update_publisher_pricing` adds those controls plus `payment_expiry_minutes` and `max_queries_per_minute`.
- Platform admins can read and record publisher credential reviews through MCP `get_publisher_credential_review` and `record_publisher_credential_review`. Employers can save their own keys for a publisher only after a valid review, and changing its endpoints, headers, or credentials invalidates the review.

### Fixed

- CLI and MCP publisher create and update accept an OAuth2 token URL with `auth_type=passthrough`, such as for Xero connections. Other OAuth2 client fields still require `oauth2_cc`.
- Guarded checkout settings accept the `ringana` provider.

## [0.13.0] - 2026-11-16

### Added

- Managed agents can expose their own MCP addresses with hiring, task dispatch, report retrieval, and template-declared tools through the existing Seren account authorization.
- Managed agent contracts include guarded form submissions, browser link restrictions, percentage service fees, expanded tool selections, and script error provenance.

### Changed

- **Breaking:** Per-agent publisher-declared MCP tools use `task_<name>` and receive their original inputs inside `arguments`, with an optional top-level `deployment_id` for hire selection. Refresh the tool list, use the prefixed name, and wrap existing tool inputs in `arguments`; when several hires exist, supply the desired deployment ID. The built-in `give_task` keeps `text` and the optional deployment selector.
- **Breaking:** Refreshed managed agent types require `routine_set_by_hirer` on owner views; `hires_per_employer`, `mcp_tools`, and `mcp_url` on catalog listings; and `error_output_source` on script exits. Browser handoffs require `message`, owner problems require `reference`, and vault provisioning proposals require `kind`. Update Rust struct literals and fixtures to supply these fields from the corresponding API values.
- Mail-read managed agents can be hired without linking a mail connection. Mail-connected hires require both provider and connection ID; provider-only CLI invocations remain accepted without linking mail.

### Fixed

- Generated requests use the owning agent and cloud schemas for shared definitions, preserving current template deployment settings, tool selections, percentage fees, script error provenance, and payment purpose.
- Managed agent MCP calls enforce read-only mode, validate task arguments before dispatch, follow report pagination, and explain historical pricing without implying that work is free.

## [0.12.0] - 2026-11-13

Managed agent run timelines include reported script errors, and response decoding accepts added fields, event types, and enum values while preserving request and integrity checks.

### Added

- `seren agent managed-template-runs` lists runs of a managed agent published by your organization. `managed-template-run` reads one run's timeline and supports `--follow`. Run summaries include exit codes, reported script error output, and report timestamps. MCP exposes these reads through `list_seren_agent_template_runs` and `get_seren_agent_template_run`.
- MCP add-on management: list published add-ons and earnings, update listings and prices, upload pictures, inspect price history, publish releases, and control visibility on managed agents you own.
- MCP publisher endpoints can declare that their final path parameter consumes the remaining path segments, including nested file paths.

### Changed

- **Breaking:** Extensible response enums gain `Other(String)` variants and no longer implement `Copy`. Update exhaustive matches to handle unknown values, and borrow or clone affected enums instead of assuming they are copied. Run-event envelopes also gain an `Other(UnknownRunOutputEvent)` variant.

### Fixed

- CLI and MCP run-event reads decode current tool-output, model-timing, and warning events, including display arguments and content.
- Response decoding accepts additional fields, relaxed response text limits, and unfamiliar response-only values. Unknown run-event types retain their full payloads in JSON output; normal CLI tables show selected metadata and summaries. Request enums, storage checksum algorithms, and known event payload validation remain strict.
- Managed agent catalog reads support task cost percentiles, capability lines up to 160 characters, and additional tool names.
- Managed mutation polling waits for a recognized terminal state, and consent checks do not infer approval from an unfamiliar status.
- MCP publisher dispatch refusals identify the violated rule without exposing paths or credentials.
- Seren Passwords access requests retain pending consent until replacement succeeds.
- MCP publisher examples use Firecrawl's v2 scrape endpoint.

## [0.11.0] - 2026-11-06

Employee management, publisher calls, skill installation, and gateway responses are aligned across the CLI, MCP, and SDK. This release also adds safer publisher deadlines and preserves approved Passwords access while grants are applied.

### Added

- Employee catalog lookup in MCP through `list_seren_agent_templates`, `get_seren_agent_template`, and `list_organization_seren_agent_templates`. Code template tools now state that they don't cover Employees and name these tools.
- Employee profile, listing, picture, and intro video management in MCP, including display-name updates, video upload, captions, poster, publication, draft discard, and template review requests.
- Template service fee management in MCP through `get_seren_agent_template_run_fee`, `set_seren_agent_template_run_fee`, and `list_seren_agent_template_run_fee_changes`.
- Exact Employee tool selection on `seren agent deploy-prompt`, `managed-preview`, and `managed-update` with `--no-tool-presets`, `--tool-allowlist`, and `--no-tools`. `--clear-tool-allowlist` restores the full tool set on updates.
- `seren orgs update` and the MCP `update_organization` tool change an organization's public name and store address.
- `--forward-caller-identity` on `seren agent create-publisher` sends a publisher stable, opaque organization and user identifiers.
- `seren agent managed-files --path <dir> --dry-run` lists the packaged files, sizes, and SHA-256 digests without uploading anything. `seren agent managed-deployment-health` shows the active revision and any health findings.
- Template release rollouts through the CLI, MCP, and SDK, and sign-in-only template hires that don't need an existing connected account.
- Publisher endpoints in MCP can declare their operation kind, name their operation ID, and set their upstream URL. Publisher updates keep every endpoint field.
- `body_text` on the MCP `call_publisher` tool forwards plain-text, Markdown, HTML, and multipart publisher bodies unchanged.
- `call_publisher` can use a Seren Storage object as its request body and accepts a caller-selected timeout covering object retrieval, paid requests, response bodies, and retries.
- SDK support for public template listings, template sign-in providers, managed recovery and template outcomes, deployment workspace snapshots, recoverable object allocations, organization funding, Cloud files, and template tool output limits.

### Changed

- **Breaking:** Update generated SDK callers for the current managed agent pricing, workload, template catalog, authentication, recovery, OAuth provider, organization funding, and Cloud file types.
- **Breaking:** Notes `download_attachment` and `download_thumbnail` return `ByteStream` instead of `()`. Use `publisher_bytes_result` to read the returned bytes.
- Employee template prices are read per run kind.
- **Breaking:** For callers of earlier `0.11.0` builds, replace `storage_publisher_result` with `publisher_result` and `StoragePublisherError` with `PublisherError`. Match the typed `PublisherErrorKind` variants instead of comparing diagnostic strings. Storage, Skills, and Notes share this response handling.
- **Breaking:** SDK intro-video responses require `shape` and `has_captions`. Update callers to use the typed fields, and update publishers that omit them before using these operations.
- Passwords attachments can be empty. Omit `--content-type` when the type is unknown; an explicitly empty value is rejected.
- MCP uses `jiff` instead of `time`, and `rmcp`, `argon2`, `aes-gcm`, `comfy-table`, `testcontainers`, and other crates are updated. Existing encrypted OAuth tokens remain readable.
- Updated guides cover publisher names and store addresses, publisher caller identity, Employee tool limits, and how managed skill scripts reach publishers.

### Removed

- **Breaking:** The `seren storage snapshots` commands and the `seren_storage_list_workspace_snapshots`, `seren_storage_latest_workspace_snapshot`, and `seren_storage_create_workspace_snapshot` MCP tools. The SDK reads workspace snapshots through the deployment instead.

### Fixed

- Seren Storage CLI commands and MCP tools no longer report failure on a healthy reply, because they now read the publisher gateway's reply.
- Wrap generated SDK Notes and Skills JSON or empty-response calls in `publisher_result` to read gateway envelopes. MCP Seren Memory tools use this handling. Generated methods alone do not unwrap envelopes; the Skills timestamp limitation below remains.
- Publisher refusals keep their status, code, and guidance in MCP, and prepaid refusals explain balances restricted to certain publishers.
- MCP tolerates transient OAuth token-store failures and serves non-null OAuth route IDs. OAuth provider updates preserve which fields were sent.
- The CLI reserves enough startup stack on Windows, honors JSON output for agent commands, names the right command in deployment status hints, and rejects incomplete eval gate settings.
- Public Skills registry browsing and installation use the configured API without requiring login or a GitHub token.
- CLI quick-start commands work for new accounts, progress messages stay out of JSON output, and tables retain complete resource identifiers. Windows builds no longer report the Unix-only skill file mode as unused.
- Managed Employee list and detail responses decode measured task costs and per-kind fee and cost pricing.
- Publisher timeouts apply consistently to payment flows, MCP resource retries, Storage metadata, downloads, and response bodies. Calls that reach their deadline consistently return `publisher_call_timed_out`, including when a Storage request times out at the same time. An expired object fetch cannot trigger a later publisher mutation.
- Passwords access requests retain approved consent while grants are applied, including when `force=true` is supplied.
- Passwords commands use the active credential for vault access, report inaccessible vaults, and preserve optional metadata.
- `call_publisher` rejects ambiguous text body content types.
- Run events preserve scalar event kinds, managed memory contracts match Core, and MCP declares picture MIME types and preserves intro video status.

### Security

- Hosted Passwords setup verifies grant access before reporting it, and revokes the replaced agent and key.
- Publisher dispatch is bound to one request's transport, and a caller's headers can't supply it.
- MCP OAuth rejects unknown fields and keeps internal database errors out of client responses.
- Skill installation validates response identity, paths, and manifest/file versions before replacing files. Unsafe symlinks and protected local session data cause a refusal instead of a destructive replacement.

### Known Issues

- Some previously observed Seren Skills production replies contain timestamps the typed SDK client rejects. Gateway envelope handling does not normalize those publisher timestamps; current production acceptance remains unverified.

## [0.10.0] - 2026-10-04

Managed agent onboarding, credential setup, and bundle delivery, plus automatic memory capture and broader organization workflows.

### Added

- Managed agent onboarding across the CLI and MCP, with durable drafts, revision-bound previews, explicit apply, resume, and cancellation.
- Template deployment and release publication through `seren agent managed-deploy-template` and `managed-publish-template-release`, with matching MCP tools.
- Employee owner controls for connected accounts, aggregate template statistics, work feedback, weekly check-ins, browser sign-in handoffs, and skill proposals.
- Publisher access requests, human consent, approved grants, and standing approval inspection and revocation for managed agents.
- Reviewed Seren Passwords setup for publisher, connector, model credential, and reference-environment proposals, with status, apply, and recovery commands.
- Cloud approval inbox operations to inspect and decide individual entries, with optional standing approval leases that limit expiry and usage.
- Managed agent incident, action, and file operations, plus headed-browser capability configuration.
- Content-addressed bundle updates, CLI repository bundle upload and apply, and MCP bundle upload and deployment from base64 content.
- Organization-scoped Cloud runs and MCP collaboration tools for revision-checked policies, assignments, revocation, and reactivation.
- Account profile and avatar operations, CLI recovery-email management, and expanded account, session, and organization SDK contracts.
- Compact Memory search and batch retrieval, plus CLI memory reconciliation, human review, and governed knowledge administration and promotion.
- Automatic memory capture and context injection through Claude Code and Codex hooks, with installation, status, flush, and retry commands.
- Explicit preview and merge commands for workspace memory histories, with resumed-session lineage.
- Optional `claude-mem` migration tooling with reviewable plans, local rehearsal, fixed-snapshot imports, resume, verification, and rollback. Requires the `claude-mem` feature.
- Private-model chat reasoning controls across the CLI and MCP.
- Hosted billing payment setup, automatic wallet reload preferences, and signup and payment-method bonuses.
- CLI `--version` support.

### Changed

- **Breaking:** Update generated SDK callers for the current Memory, Passwords delegation, managed workload, and deployment-view types. Template deployments return restricted owner views.
- Hosted MCP uses stateless streamable HTTP transport and publishes SEP-2549 cache hints for its tool catalog.
- Managed updates preserve omitted workload fields, follow durable operation receipts, and use deployment-scoped Cloud lifecycle routes.
- Synchronized SDK contracts include publisher operation metadata, credential requirements, direct-message operator identities, and current approval, browser, capture-recovery, and reconciliation models.
- `seren oauth connect` confirms the exact connection from its consent attempt and writes progress to stderr. The MCP `consume_user_oauth_connection_result` tool consumes that state-bound result.
- Updated CLI, MCP, and SDK workflow guides, and added account and organization collaboration SDK examples.

### Removed

- The duplicate root `openapi/` directory. SDK generation and packaging use the specifications in `sdk/openapi/`.

### Fixed

- Windows Memory hook setup recognizes native executable paths and resolves the user home directory without requiring `HOME`.
- SerenDB query results preserve arbitrary JSON cells and numeric precision. Query failures retain bounded response details and request IDs.
- Cloud approval resolution resumes the exact run and checks its execution identity instead of starting another run.
- CLI and MCP run-event summaries read flattened fields and preserve conversation refusal codes and retry guidance.
- Failed or queued memory captures retain their turns for retry and report delivery status without blocking session startup.
- Managed deployment output preserves JSON object fields, counts template owner views correctly, and decodes publisher-scoped rollback responses.
- Managed Passwords setup preserves proposal and revision bindings, reports recovery state, and supports cancellation of unapplied setups.
- Realtime capability defaults use the canonical `openai` provider spelling.

### Security

- Queued hook transcripts are encrypted at rest. Delivery errors remain bounded and redacted, and capture applies the organization's policy.
- Collaboration management and managed Passwords setup require signed-in human authority. Owner controls reject runtime credentials and organization work contexts.
- MCP publisher mutations do not retry automatically. Proposal tools distinguish safe recovery from a new authorization decision.
- Standing approval leases cover only the held operation, and email sends require approval for each message.
- Template publication requires a user API key explicitly scoped to `managed-agent-template:publish`.

## [0.9.0] - 2026-07-27

Self-contained Rust SDK packaging, broader Seren Storage and Seren Memory publisher workflows, and expanded managed employee operations.

### Added

- The Rust SDK package is named `seren-sdk` with the library name `seren`. It bundles synchronized OpenAPI inputs so it builds outside the workspace, supports environment-based client configuration, and exposes static Seren product examples.
- Runnable SDK examples: `quickstart`, `product_catalog`, `memory`, and `employee_lifecycle`, with `employee_lifecycle` previewing a bundle offline before testing and deploying it. Self-contained employee bundles cover the Chief Financial Officer, Launch Operations Coordinator, Research Analyst, and Site Reliability Engineer.
- Seren Storage publisher support across the SDK, CLI, and MCP for bucket and object operations (upload, download, list, delete), agent bucket grants, and deployment workspace snapshots. The generated SDK client covers the full Seren Storage API, including multipart transfers, lifecycle and restore operations, and usage reporting.
- Seren Memory publisher support across the SDK, CLI, and MCP for health, session context assembly, recall, durable storage, listing and retrieval, conversation-turn extraction, soft and permanent deletion, retained source export, dated relationship timelines, memory connections, and governed knowledge discovery. The generated SDK client covers the rest of the Seren Memory API, including document and error ingestion, memory revision and status operations, and knowledge-domain, grant, model, operation, and record administration.
- Seren Memory source erasure across the generated SDK, CLI, and MCP server. Callers can permanently delete retained sources and their derived memories by stable external source ID, source URI, or both, with optional project narrowing.
- Managed employee tools for cloud operations, deployment health, resources, activity, declared tool references, capability and realtime policies, and graph-memory defaults.
- Durable employee conversations across the CLI and MCP: `seren agent cloud conversation list|messages` pages conversations and their messages for a deployment, with optional run records for run-backed messages.
- Agent-owned future run schedules across the CLI and MCP: `seren agent cloud schedule list|create|cancel` creates one-shot (timestamp or delay) and cron schedules keyed by a caller-supplied idempotency key, optionally continuing a durable conversation. Scheduling currently requires an `always_on` deployment on the `aws_container` compute backend.
- `seren agent cloud run state` and the matching MCP tool return the current live state for a run, with optional deployment scoping.
- Employee tool catalog inspection across the CLI and MCP: list the tools visible to a managed deployment, describe a single tool, and list resolved tool groups.
- Generated `skill.md` guidance is retrievable for a publisher and for the core Seren API, through both the CLI and MCP.
- Managed deployments can attach existing SerenDB databases through skill manifests and managed-agent configuration, with read-only access by default and policy-gated read-write access.
- SerenDB connection strings can target a specific database through a new optional database-name override.
- `seren psql` opens an interactive psql session against a branch, resolving the connection string from CLI context with endpoint, database, role, pooling, and SSL-mode overrides.
- Private-model organization policies expose typed data-handling attestations across the generated SDK, CLI, and MCP server, including training-use and retention declarations.
- Publisher passthrough auth supports header rewrites: a JSON map of client header names to upstream header names (for example `X-Passthrough-Authorization` to `Authorization`), configurable on publisher create and update in the CLI and MCP.
- User OAuth account identities are visible and selectable through the MCP server. Assistants can list providers and connections, start a human consent flow, select a provider default, pass an explicit connection to publisher calls and MCP discovery, and pin `oauth_connection_id` on managed-agent publisher tool references. The CLI now displays default connections and provides `seren oauth default <connection-id>`.
- Hosted publisher calls forward settlement receipt and settled-charge metadata through MCP results so clients can correlate charges and apply local spend controls.
- Approval-gated Research Analyst publishing and Site Reliability Engineer coordination actions in the bundled employee examples.

### Changed

- Seren Passwords supports atomic vault membership access-level changes across the SDK, CLI, and MCP. Local mode applies the update directly; hosted mode returns a targeted browser handoff for user and agent identities, and rejects handoffs whose target has no active membership or whose access level is unchanged.
- **Breaking:** The `api` crate is renamed to `seren-sdk`; the Rust library name remains `seren`, so `use seren::...` code is unchanged. Update Git and path dependencies to reference the new package name. For this release, use `seren = { package = "seren-sdk", git = "https://github.com/serenorg/seren.git", tag = "v0.9.0" }`.
- **Breaking:** Generated SerenDB `seren_db_get_connection_string` callers must provide the new optional database-name argument, using `None` to retain the previous behavior.
- The bundled Seren Memory OpenAPI document uses the gateway-relative publisher path.
- Managed deployment clients use the current nested workload contracts and expose richer operation summaries, projection data, health, resources, and activity.
- Hosted Passwords grants bind to API-key credentials, reuse compatible pending grants, keep sessions warm through consent, and support reauthentication and reconsent without discarding retryable state.
- MCP managed-agent, publisher, and text-response API calls preserve bounded upstream status, response excerpts, headers, and request IDs instead of returning opaque failures.
- Tagged releases validate workspace and changelog metadata, isolate concurrent tag runs, use locked Cargo commands, and support safe reruns.

### Removed

- **Breaking:** Organization object storage moved from the Seren Core API to the Seren Storage publisher. The legacy core routes, generated SDK methods, `seren object-storage` command, and matching MCP tools are removed; use the `seren_storage_` SDK and MCP methods and `seren storage` CLI commands.
- **Breaking:** The seren-cloud run-stream close endpoints are gone from the API, so the generated `seren_cloud_run_stream_close` and `seren_cloud_deployment_run_stream_close` SDK methods, the `seren agent cloud run stream-close` command, and the corresponding MCP tools are removed. Close a run stream by ending the SSE connection, and reattach with `seren agent cloud run stream --last-event-id`.

### Fixed

- Seren Passwords uses canonical membership grants, validates local master-password length, routes local helper operations correctly, and restores hosted gateway transport authentication.
- Generated Passwords clients include the required invitation email contract and the current redemption and vault-rotation fields used by the CLI and MCP server.
- MCP publisher access handles streamable-HTTP handshakes, normalized tool schemas, upstream reauthentication, and transient session restore failures reliably.
- Managed cloud deployment requests use the current nested API shape and surface upload, deployment, and validation failures with actionable diagnostics.
- OAuth disconnect resolves connections by connection ID and treats already-removed upstream connections as a successful local cleanup.
- MCP publisher conflicts caused by multiple OAuth accounts now return connection-selection guidance and bounded identity metadata instead of being misreported as duplicate request IDs.

### Security

- Hosted Seren Passwords gateway URLs require HTTPS except for loopback development endpoints.
- Passwords membership and invitation flows verify canonical recipient identities while keeping plaintext invitee email transient.
- Upstream API error details are length-bounded before being returned through MCP, while request IDs remain available for support correlation.
- Managed-agent OAuth bindings are validated against the deployment user's active connection and the publisher's provider, and both native and Cloudflare runtimes reject per-call attempts to override the bound identity.
- API-key management and agent provisioning require a signed-in user session; API keys cannot list, create, revoke, or mint other API keys.
- MCP publisher calls reject the Seren `Authorization` header as an upstream credential and require the publisher's configured passthrough source header.

### Documentation

- Root, CLI, and MCP READMEs refreshed to describe Seren Employees, Seren Storage, and Seren Memory workflows. The root and SDK READMEs document using the `seren-sdk` package from the tagged Git release.
- SDK README and examples document environment-based configuration and the runnable quickstart, catalog, memory, and employee-lifecycle programs.
- Bundled OpenAPI specs synced and expanded to cover Seren Storage, Seren Memory, notes, skills, and the latest Seren Agent and seren-cloud schemas used by generated SDK clients.

## [0.8.0] - 2026-06-05

Seren Passwords CLI, MCP, and SDK integration release.

This release adds end-to-end encrypted Seren Passwords workflows across the CLI and MCP server, including hosted MCP delegation consent, local MCP user-mode unlocks, vault and item operations, attachments, live shares, approvals, invitations, membership management, vault key rotation, and native import/export. It also refreshes bundled OpenAPI specs so the generated SDK exposes the publisher and core methods used by these flows.

Alongside Seren Passwords, this release adds a profile-scoped `seren agent dev` workflow, direct seren-cloud bundle and runtime deployment across the CLI and MCP, managed agent bundle delivery, and MCP publisher fixes.

### Added

- Seren Passwords CLI command groups for vaults, items, attachments, agents, audit logs, approvals, memberships, invitations, live shares, import, export, and local password generation
- Hosted Seren Passwords MCP delegation flow with browser consent, grant status polling, hosted agent credential storage, and UI handoff URLs for hosted-only signing or bulk plaintext operations
- Local MCP Seren Passwords user mode with `passwords_unlock`, local-only vault creation, membership grants, invitation completion, and vault key rotation
- MCP Seren Passwords tools for vault and item access, attachments, approvals, invitations, memberships, live shares, import/export in local mode, and hosted handoffs where account signing or bulk plaintext should stay in the browser
- Attachment upload, list, download, delete, rotation re-wrap, and native import/export support across CLI and MCP
- Native plaintext vault import/export format with attachment inclusion by default and `--exclude-attachments` support
- Vault key rotation workflows for the CLI and local MCP
- Live item share inspection and revocation in the CLI and MCP
- CLI `seren passwords generate-password` for local random, hex, and passphrase generation
- CLI `--master-password-stdin` and `--master-password-file` options for noninteractive Seren Passwords unlocks
- Local MCP `--passwords-master-password-file` startup option for `seren-mcp start` and `seren-mcp start:http`
- Generated SDK support for Seren Passwords delegation requests, agent identities, attachments, vault rotation, and create-agent fields
- Generated SDK support for create-default-organization API keys with agent key type, agent identity id, and publisher scopes
- Wallet transfer client methods exposed through the generated SDK
- CLI `seren agent dev` packages a directory of instruction files and deploys it to a per-user `dev-` namespace, keeping developers in one org from colliding on a shared dev agent
- Direct seren-cloud bundle and runtime deployment from the CLI and MCP, with presigned bundle uploads and runtime overrides (auto, python, javascript, typescript, rust, rust_wasm_adk)
- `seren agent cloud deployment bundle get` for uploaded deployment bundle metadata, plus revision bundle download
- Managed agent bundle delivery across the CLI and MCP
- Generated SDK support for seren-agent instruction patch updates

### Changed

- Seren Passwords API calls in the CLI and MCP now use generated SDK methods instead of hand-rolled HTTP calls
- Publisher OpenAPI specs are merged under the generated `/publishers/<slug>` path convention, including the Seren Passwords publisher prefix
- CLI and MCP password export/import flows preserve attachment references by remapping attachment ids on import
- Hosted MCP uses UI handoffs for operations that require account signing keys or would return whole-vault plaintext
- Local MCP keeps account signing operations local-only and rejects hosted `passwords_unlock`
- CLI master password source precedence is explicit input flag, then `SEREN_PASSWORDS_MASTER_PASSWORD`, then interactive prompt
- CLI and MCP master password file reads strip exactly one terminal newline while preserving intentional password content
- MCP hosted mode rejects local master-password-file startup configuration

### Fixed

- Seren Passwords hosted delegation requests now use the generated publisher-prefixed endpoint instead of an unprefixed gateway path
- CLI and MCP gateway envelope parsing handles direct data responses, metered gateway envelopes, and stringified gateway bodies
- CLI and MCP import paths clean up newly created items when attachment upload fails
- CLI rejects attempts to read both the master password and an item secret from the same stdin stream
- Export shapes are aligned across CLI, MCP, and UI-compatible native format fields
- Generated SDK response parsing preserves useful upstream status and body diagnostics through CLI and MCP error mapping
- MCP bounds publisher logo upload hangs with a request timeout
- MCP supports raw (non-JSON) request bodies for publisher calls

### Security

- Hosted MCP stores hosted agent credentials encrypted at rest and keeps account signing keys out of hosted mode
- Password item output remains redact-by-default unless explicitly revealed
- Native import/export writes plaintext vault exports only to explicit files and avoids stdout secret dumps
- Local MCP and CLI derive account keys from the master password only for local user-mode operations and keep derived sessions in memory

### Documentation

- Bundled OpenAPI specs synced for Seren Passwords, Seren Agent, seren-cloud, credential secrets, remote HTTP audit kinds, and core API key fields used by generated SDK clients

## [0.7.0] - 2026-05-01

seren-models SDK support and managed agent lifecycle controls.

This release adds `seren-models` SDK support, exposes managed `seren-agent` start/stop/delete lifecycle operations in the CLI and MCP server, and updates CLI and MCP managed-agent flows for the new workload model.

### Added

- `seren-models` publisher OpenAPI spec support in SDK generation
- `seren agent managed-start|managed-stop|managed-delete` commands for managed `seren-agent` deployment lifecycle operations
- MCP tools for managed `seren-agent` deployment start, stop, and delete operations

### Changed

- Publisher-specific OpenAPI paths now take precedence during SDK generation
- OpenAPI specs synced with the latest seren-core agent, cloud, db, models, and private-models schemas
- CLI and MCP managed-agent deploy/update flows now use the regenerated `AgentSpec`, `AgentSpecUpdate`, `WorkloadSpec`, `WorkloadExecution`, `WorkloadLimits`, `EvalGate`, and typed cloud deployment shapes
- Cloud config update helpers align with the latest SDK shape for alert policies and eval gates
- Cloud config update errors now point managed `seren-agent` users toward the managed-agent update path for workload-level changes

### Fixed

- Private-models chat request construction works with the publisher-specific generated SDK request type
- MCP SQL and SQL transaction requests apply the requested timeout to the underlying HTTP request, overriding shorter client defaults

### Documentation

- Root README package table now describes the workspace SDK, CLI, and MCP components without implying external package publication
- Root README release-install guidance now reflects the single `seren` binary and `seren mcp ...` commands
- CLI and MCP README files document managed `seren-agent` start, stop, and delete lifecycle commands

## [0.6.0] - 2026-04-24

seren-cloud, seren-agent, and private-model SDK updates.

This release adds seren-cloud audit inspection, deployment filesystem access, deployment spend output, and generated `seren-agent` and `seren-private-models` SDK methods to the CLI (`seren agent ...`, `seren orgs private-models-policy ...`) and MCP server.

### Added

- `seren agent cloud audit list|get|verify` for seren-cloud audit inspection
- `seren agent cloud deployment spend|audit|fs|fs-read-text|fs-read-bytes` for per-deployment spend and filesystem inspection
- `seren agent cloud run audit|evals|events` plus deployment-scoped variants via `--deployment-id`
- `seren agent cloud run artifacts|stream|stream-close` support `--deployment-id` for deployment-scoped endpoints
- `seren agent private-models list|catalog|chat` backed by the generated `seren-private-models` SDK
- `seren agent managed-capabilities|managed-list|managed-test-run` for seren-agent publisher discovery and draft execution
- `seren orgs private-models-policy get|update` for organization-level private-model policy management
- `seren orgs skills` organization custom skill management commands
- MCP tools for private models, seren-agent capabilities and draft runs, cloud audit/spend/fs/evals/events, and deployment-scoped run stream close
- Multi-arch `seren` binaries (macOS, Linux gnu/musl, Windows) published on each `v*.*.*` tag via GitHub Releases
- `CHANGELOG.md` release notes

### Changed

- Managed seren-agent MCP tools use the generated SDK client instead of raw HTTP, preserving authentication and request metadata
- `approval_decisions[].decision` assertions compare against the typed `CloudRunApprovalDecisionValue` enum
- CLI API base selection uses `SEREN_API_BASE`
- `cargo run` defaults to the `seren` binary
- Cloud CLI error messages clarified
- Tag trigger removed from `binaries.yml` so it no longer races the new `release.yml` on tag push
- Publisher OpenAPI specs synced with the latest core publisher APIs

### Removed

- MCP health endpoints

## [0.5.0] - 2026-03-28

Managed seren-agent, seren-cloud evals, and eval gate release.

This release adds managed deployment flows for the `seren-agent` publisher (inspect, update, preview, rollback, templates, presets, policies, revisions), seren-cloud eval management (eval sets, cases, runs, verdicts, scheduled execution, replay comparison, eval gates), SSE-resumable run streams, approval inbox actions, and organization-wide cloud overview commands. The CLI also exposes MCP server commands through the `seren` binary.

### Added

- Managed seren-agent deployment clients: inspect, update, preview, rollback, revisions, templates, presets, and policies
- seren-cloud eval control plane: eval sets, cases, runs, run summaries, criteria, verdicts, scheduled execution
- seren-cloud eval gates on managed seren-agent deployments
- Server-side replay capture comparison for seren-cloud runs
- Approval inbox downstream actions and approval action commands
- Organization-wide seren-cloud overview commands with deployment-labeled activity
- Run stream resume controls and async run controls across CLI and MCP
- `seren mcp` subcommands expose MCP server commands through the main `seren` binary
- Prompt-based cloud deploy flows with auto bundle/orchestration routing
- Remote delegation support on managed agents
- Onchain wallet status output on MCP
- Default prompt deployments route through `seren-agent`

### Changed

- Grouped `seren agent cloud` commands under a single command tree
- Run inspection output includes eval capture and trace details
- seren-cloud activity commands support JSON output
- Deploy clients forward orchestration configuration fields
- Managed revision summaries updated to match API
- Managed agent workflows simplified around generated `seren-agent` schemas
- Wallet responses preserved intact across MCP flows

### Fixed

- MCP normalizes stringified JSON payloads in `call_publisher`
- MCP wallet onchain status output includes complete response data
- SDK is wasm-compatible (removed non-portable dependency)

### Removed

- Previous CLI command aliases

### Documentation

- Managed-agent eval gate examples
- CLI configuration path documentation fixes
- MCP docs and branding refresh

## [0.4.0] - 2026-03-01

seren-db publisher support, initial seren-cloud support, agent tasks, and telemetry release.

This release adds `seren-db` publisher support to the CLI and MCP, including connection URI endpoints. It also adds seren-cloud agent deployment and run management (cron, ephemeral, always_on; Python/TypeScript/Rust runtimes; Daytona and Cloudflare backends; deploy/run/cancel/history/config-update/artifact filters), agent task and skills command groups, geographic routing, Prometheus metrics, and multi-arch GitHub Release binaries.

### Added

- `seren-db` publisher support in CLI and MCP, including connection URI endpoints
- seren-cloud agent deployment and management tools in CLI and MCP
- Deploy backend selection (Daytona, Cloudflare) and runtime-kind options
- TypeScript and Rust runtime support; Rust and Cloudflare Python routing for deploys
- `seren-agent` deploy publisher support in CLI and MCP cloud deploy flows
- Run history, run details, run filters, cancel support, run payloads, environment CRUD
- Source and artifact filters for run history
- Agent task MCP tools and CLI commands
- `seren cli skills` command group for discovering and installing agent skills
- `--follow` streaming and run-local A2A agent support
- Generic database config for publishers (CLI and MCP)
- Provider-specific `database_config` examples in docs
- Geographic routing support across MCP
- MCP geo proxy metrics
- Prometheus metrics and JSON structured logging for MCP
- Multi-arch GitHub Releases binaries workflow (`binaries.yml`)
- `pay_per_use` billing with `upstream_cost_response_path`
- Passthrough publisher auth in CLI and MCP

### Changed

- MCP issues permanent access tokens; refresh tokens removed from response
- MCP requires `OAUTH_TOKEN_ENCRYPTION_KEYS` and removes session auth fallback
- MCP telemetry metrics wired through the server and log noise reduced
- x402 auto-approve uses atomic units; USD deposits parsed as integer cents
- Upgraded `rmcp` 0.11 to 0.16 (MCP protocol), OpenTelemetry 0.27 to 0.31, and prometheus 0.13 to 0.14

### Fixed

- Atomic USD formatting no longer uses floats
- `use_cases` preserved on publisher create
- Templates support Python-only and TypeScript-only layouts
- CLI SSE streams normalize line endings and handle terminal status correctly

## [0.3.0] - 2026-02-06

MCP routing and DataResponse response envelope release.

This release moves MCP proxy routing under the `/_mcp/` prefix, centralizes transport handling with request-id support, and syncs the OpenAPI spec to the DataResponse response envelope standard.

### Changed

- MCP adopts `/_mcp/` routing prefix and separates query strings cleanly
- MCP proxy paths fixed, transport centralized, and request-id propagation added
- OpenAPI synced to DataResponse response envelope standard; CLI and MCP callers updated

## [0.2.0] - 2026-02-04

Org-scoped publisher APIs and publisher tool consolidation release.

### Changed

- CLI and MCP updated to use the new org-scoped publisher APIs
- MCP publisher tools consolidated into a single `call_publisher` tool
- MCP publisher calls use `/publishers` and GET payments

### Fixed

- `upload_publisher_logo` has timeout and tracing
- `call_publisher` validates parameters and forwards `request_id`

### Documentation

- README AI agents reference and skills section added

## [0.1.0] - 2026-02-03

Initial public release of the Seren CLI, MCP server, and Rust SDK.

### Added

- `seren` CLI for managing seren-db projects, databases, branches, endpoints, roles, organizations, publishers, and agent tasks
- CLI support for project defaults and context, branch expiration/reset/restore/metadata, schema diff, VPC options, logical replication, endpoint health/metrics, endpoint lifecycle commands, IP allow lists, and direct/proxy/pooled connection strings
- CLI support for billing usage, invoices, billing health, organization members and invites, sessions, webhooks, audit logs, RBAC, branch protection, replication slots, and `env init`
- Seren MCP server in three modes: stdio, HTTP with bearer token, and HTTP with OAuth 2.1 + PKCE (Postgres-backed token storage with embedded migrations)
- MCP tools for projects, branches, databases, roles, endpoints, SQL proxy access, publisher management, publisher documentation, API key management, wallet status, task suggestions, and x402 payment flows
- MCP session persistence, stale-session recovery, request ID middleware, OAuth protected resource metadata, consent flow, refresh-token hashing, upstream OAuth token encryption, JWT secret rotation, and upstream OAuth circuit breaker
- Rust SDK (`seren` crate) generated from the OpenAPI spec
- API key authentication for hosted OAuth mode with 5-minute validation cache; permanent access tokens with stable refresh; multi-session authentication across platforms
- OAuth BYOC publisher connections: CLI OAuth commands, MCP OAuth auth for publisher update and logo upload, CLI/MCP organization OAuth provider management, user identity forwarding to upstream APIs
- Publisher API endpoints under `/agent/mcp/*`, including BYOC OAuth fields (`oauth2_cc` credentials), per-HTTP-method pricing, endpoint-level pricing, `api_key_header`/`api_key_query_param`, `api_url`, `resource_name`, and `resource_description`
- Auto-recovery when an LLM uses the wrong tool for a publisher category
- `timeout_ms` parameter for SQL queries in MCP
- MongoDB Atlas database type support
- x402 payment proxy for remote gateway mode, prepaid credits, local wallet signing, checkout sessions, and SerenBucks terminology
- Dockerfile and hosted deployment support for the MCP server

### Documentation

- Root README, CLI documentation, MCP setup documentation, generated MCP tool docs, and Claude Code MCP installation instructions
