# Seren MCP Server

Model Context Protocol (MCP) server for SerenAI. It lets Claude, Codex, and other MCP-compatible assistants operate SerenDB and the Seren agent platform directly from a conversation.

Seren MCP is the agent-facing control plane for Seren. Once connected, an assistant can deploy Seren Employees and other managed agents on Seren Cloud, request approved vault access, fetch skills and model-service guidance, inspect backend state, work with Postgres databases and branches, manage supporting storage, and use payment flows without switching to a dashboard.

## What Assistants Can Do

| Area | MCP capabilities |
|------|------------------|
| Seren Employees and managed agents | Create and resume guided onboarding resources, review and apply their exact desired deployment, deploy prompt-defined `seren-agent` services on Seren Cloud, inspect revisions, preview updates, roll back deployments, and configure tool presets, model policy, approval policy, eval gates, and remote A2A delegation |
| Seren Cloud operations | Get organization-wide cloud overview, list deployments, inspect runs and conversations, stream activity, approve or reject pending actions, manage schedules, and inspect artifacts/eval sets |
| Seren Passwords | Let agents list vaults and retrieve approved secrets through encrypted vault access, hosted browser consent, scoped agent identities, read approvals, audit logs, and local unlock modes |
| Skills, models, and services | Fetch publisher and Seren API skill docs so the assistant learns an integration before calling it, create and publish organization custom skills, apply private-model policy and model routing, and reach the notes, memory, and browser-automation services Desktop agents build on |
| Publisher integrations | Discover Seren publishers, inspect and select user OAuth account identities, list MCP tools/resources exposed by a publisher, estimate cost, and call SQL/API/MCP publishers through one interface |
| Backend context | List projects, branches, databases, roles, endpoints, connection strings, and organization resources so the assistant understands the current environment |
| Database work | Create projects and branches, run SQL, inspect schema differences, manage databases/roles, and prepare connection strings for application code |
| Object storage | List Seren Storage buckets, upload base64 payloads, create presigned uploads, list and download objects, delete by object ID or key, and manage agent grants |
| Payments | Use prepaid balance flows for publisher access, request wallet transfers, or use local x402 wallet signing when running a local MCP server |

## Seller analytics

These read-only tools require the selling organization's Owner or Admin.

| Tool | Report |
|------|--------|
| `list_organization_analytics_products` | Products and the default day time zone |
| `get_organization_analytics_statement` | Money by day and product |
| `get_organization_analytics_customers` | Customer and usage counts by day and product |
| `get_organization_analytics_visits` | Employee visits, hire funnel and sources; unavailable numbers are null, never zero |

## Publisher management

Omit `wallet_address` and `wallet_network_id` from `create_publisher` to be paid in SerenBucks only. Provide both fields together to receive on-chain payments; on-chain payment stays off until you add a wallet with `update_publisher`.

Alongside `create_publisher`, `update_publisher`, `update_publisher_pricing`, and `upload_publisher_logo`, organizations can list, delete, configure models and daily availability windows for, and inspect earnings for their own publishers:

| Tool | Purpose |
|------|---------|
| `list_organization_publishers` | List the publishers your organization owns, active or switched off, with their slugs, prices and endpoints |
| `list_publisher_models` | List the models one of your organization's pay-per-use API publishers offers, with prices per million tokens, limits, features, and whether each model is live or still being checked |
| `set_publisher_models` | Replace the full list of models and per-token prices offered by one of your organization's pay-per-use API publishers (blocked in read-only mode) |
| `get_publisher_availability_window` | Read one of your organization's publishers' daily availability window configuration and current live status |
| `set_publisher_availability_window` | Replace one of your organization's publishers' daily availability window configuration (budget, UTC start hour, compute cost, idle buffer, and revenue exclusions; blocked in read-only mode) |
| `delete_publisher` | Delete one of your organization's publishers (blocked in read-only mode; confirm with your user first or pause with `update_publisher` `is_active: false`) |
| `get_publisher_earnings` | Read what one of your organization's publishers has earned from calls, per asset (separate from Employee earnings in `get_organization_earnings`) |

## Publisher caller identity

Publisher owners can set `forward_caller_identity: true` on `create_publisher` or `update_publisher` to share stable, opaque organization and user identifiers with their upstream in `X-Seren-Caller-Organization-Id` and `X-Seren-Caller-User-Id`. The setting defaults to off. Omit it from an update to retain the current setting, or send `false` to disable it.

The organization identifier is scoped to the publisher and authenticated hiring organization. The user identifier is scoped to the publisher, authenticated hiring organization and authenticated user, so the same user receives different identifiers in different organizations or at different publishers. Neither value is a raw Seren account ID. This feature sends no agent, deployment or run identifiers and does not grant access to Seren resources. Publishers must authenticate Core delivery and enforce their own authorization; existing wallet and payment behavior remains unchanged. The identifiers are pseudonymous, not anonymous: request content and existing payment headers can still identify or correlate callers.

Only API and MCP integration publishers support the setting; external MCP publishers using passthrough authentication do not. Core refuses a missing key or required organization or user context before dispatch. A successful write must echo `forward_caller_identity: true` when requested; otherwise the tool reports an error. Inspect the publisher before retrying because an older server may have saved the other fields while ignoring this setting.

## Publisher database access

Publisher owners can set `database_access` on `update_publisher` (not on `create_publisher`, whose route does not accept it), only for a publisher whose database is a SerenDB database. Send `{"callers": "everyone"}` to admit any caller Seren admits, or `{"callers": "own_managed_agents", "reader_role": "<database role>"}` to admit only hires of managed agents your organization publishes, whose queries then run as that database role. Omit it to keep the current setting. Only the organization's Owner or an Admin can change it. The tool fails when the server does not confirm the setting in its answer; inspect the publisher before retrying.

## Hosted vs Local

Most users should start with the hosted streamable-HTTP endpoint. It requires no local process and uses OAuth 2.1 for account authorization:

```bash
claude mcp add --scope user --transport http seren https://mcp.serendb.com/mcp
```

Run locally when you need an API key based stdio server, a custom API backend, local Seren Passwords unlock mode, local x402 wallet signing, or development access to MCP logs:

```bash
seren mcp start
```

## Skills over MCP

Clients that support the MCP Skills extension can discover Seren API, Seren Agent, Publishers, and SerenDB over the same MCP connection. The server reads the official public skill bundles and caches them for up to a minute. Hosted connections use the usual Seren sign-in. In Claude Code 2.1.331 or later, use `/skills` to find the skills. A connection named `seren` exposes Seren API as `/seren:api`. The [MCP Skills extension](https://modelcontextprotocol.io/seps/2640-skills-extension) describes discovery and file retrieval.

## Features

- Hosted streamable-HTTP MCP at `https://mcp.serendb.com/mcp`
- Local stdio mode through the unified `seren` CLI binary
- HTTP bearer mode for local testing
- OAuth 2.1 (Authorization Code + PKCE) mode for hosted deployments
- Read-only mode for safer inspection-only use
- Seren Passwords hosted delegation and local vault unlock modes
- Optional local x402 wallet signing for advanced paid publisher flows
- Tool schemas normalized for strict MCP clients

## OAuth session availability

Hosted OAuth authentication caches successful refresh-token-hash lookups in each replica for up to 60 seconds, never past the session's own expiry. JWT validation still runs for every request. A lookup that finds no live session (missing, revoked or expired) is never cached. Revocation is therefore not immediate for a session that was already cached: each replica holding the entry, including the replica that processed the revocation, can keep accepting the session until that entry expires, at most 60 seconds after it was cached. Upstream credentials refreshed outside a replica's own middleware, such as by another replica or the token endpoint, can likewise remain cached for up to 60 seconds; the middleware always rereads the stored record before it refreshes upstream credentials itself. Once the refresh lock is acquired, a failed refresh outcome, including an authoritative lookup that finds no live session, removes that replica's cached entry. Failures acquiring the lock do not evict the entry.

Each token-store lookup attempt has a two-second limit. A timeout or transient database failure is retried once after 100 milliseconds, so one lookup takes at most 4.1 seconds; permanent database errors are not retried. Exhausted transient failures feed a token-store circuit breaker that is separate from the breaker for upstream OAuth and API-key validation. While it is open, lookups not served from the cache fail immediately, and a valid cached lookup can still succeed.

A failed lookup returns HTTP 503 with `Retry-After: 5`; an authoritative missing-session result returns HTTP 401 instead. OAuth endpoint server errors contain a generic description, with internal error details logged server-side. Refresh-lock acquisition, token persistence and upstream token refresh still depend on their existing services and are outside the bounded lookup budget.

## Usage Modes

### Hosted (Remote)

If your MCP client supports Streamable HTTP servers, connect to:

- `https://mcp.serendb.com/mcp`

Authentication is handled via OAuth 2.1 (Auth Code + PKCE).

### Local

Run the MCP server locally if you need full control or are developing:

#### Cargo (Rust)

```bash
# Build/install from source
git clone https://github.com/serenorg/seren.git
cd seren
cargo install --path cli

# Or install directly from Git (no clone)
cargo install --git https://github.com/serenorg/seren.git seren-cli
```

#### Docker

```bash
# Run the hosted MCP server image
docker run -p 8080:8080 ghcr.io/serenorg/seren-mcp:latest

# With environment configuration
docker run -p 8080:8080 \
  -e DATABASE_URL="postgres://..." \
  -e PUBLIC_URL="https://mcp.example.com" \
  -e JWT_SECRET="replace-with-32-byte-secret" \
  -e OAUTH_TOKEN_ENCRYPTION_KEYS="replace-with-32-byte-secret" \
  ghcr.io/serenorg/seren-mcp:latest
```

#### GitHub Releases

Download pre-built binaries from GitHub Releases (tagged versions): https://github.com/serenorg/seren/releases

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `API_URL` | SerenAI API base URL | `https://api.serendb.com` |
| `SEREN_PASSWORDS_API_URL` | HTTPS Seren API gateway base URL for Seren Passwords vault traffic | Defaults to `API_URL` |
| `SEREN_PASSWORDS_URL` | Seren Passwords browser app base URL for hosted delegation consent | `https://passwords.serendb.com` |
| `API_KEY` | SerenAI API key (for `start`/`start:http`) | Required |
| `AUTH_TOKEN` | Auth token for `start:http` (bearer) | Required for `start:http` |
| `DATABASE_URL` | Postgres URL for OAuth token storage | Required for `start:server` |
| `PUBLIC_URL` | Public base URL of this server | Required for `start:server` |
| `JWT_SECRET` | HS256 secret for signing MCP access tokens (min 32 bytes) | Required unless `JWT_SECRETS` is set |
| `JWT_SECRETS` | Comma-separated HS256 secrets (first signs; all validate for rotation) | Optional |
| `OAUTH_TOKEN_ENCRYPTION_KEYS` | Comma-separated keys for encrypting upstream OAuth tokens at rest (first is primary; others allow rotation). Use a single value for one key. | Required for `start:server` |
| `OAUTH_REDIRECT_URL` | Public URL for OAuth browser redirects | Defaults to `API_URL` |
| `UPSTREAM_TIMEOUT_SECS` | Timeout for upstream API requests | `15` |
| `UPSTREAM_CONNECT_TIMEOUT_SECS` | Connect timeout for upstream API | `5` |
| `WALLET_PRIVATE_KEY` | Ethereum private key for x402 crypto payments (local mode only) | Optional |
| `CLEANUP_TOKEN` | Bearer token to enable /cleanup endpoint | Disabled |
| `HOST` | Listen host | `0.0.0.0` |
| `PORT` | Listen port | `3000` |
| `READ_ONLY` | Enable read-only mode (blocks write operations) | `false` |
| `RUST_LOG` | Log level | `seren_mcp=info` |

### Stored token encryption keys

The hosted server keeps upstream sign-in tokens and hosted Seren Passwords agent credentials in
Postgres, encrypted with the first key in `OAUTH_TOKEN_ENCRYPTION_KEYS`. The other keys only open
values stored under them. The server refuses to start without a key, never stores a value
unencrypted, and treats a stored value that is unencrypted or that no listed key opens as absent:
the client is asked to sign in again.

When a value opens with a key other than the first, the server rewrites it under the first key
in the same request. At start-up each replica also runs a bounded sweep over the stored tokens
and credentials that rewrites values under older keys and deletes rows that are unencrypted or
that no listed key opens. It logs one `stored_token_key_sweep` line per table with counts only:
values under each key position, unencrypted values, values no key opens, rewrites and deletions.

To replace a key:

1. Put the new key first and keep the old one after it, for example `OAUTH_TOKEN_ENCRYPTION_KEYS="new-key,old-key"`.
2. Deploy, and wait until every replica's `stored_token_key_sweep` lines report nothing under key position 1 (redeploy or restart to run the sweep again if a table had more changes than one run makes).
3. Remove the old key and deploy again.

### Claude Desktop Setup

#### Method 1: Using the Hosted Remote Server (Recommended)

The easiest way to use Seren MCP is through the hosted server at `mcp.serendb.com`. No local installation is required.

**Using the Claude CLI:**

```bash
# Add hosted Seren MCP server globally (recommended - available in all conversations)
claude mcp add --scope user --transport http seren https://mcp.serendb.com/mcp

# Or add to current project only
claude mcp add --scope local --transport http seren https://mcp.serendb.com/mcp
```

**Manual configuration:**

```json
{
  "mcpServers": {
    "seren": {
      "url": "https://mcp.serendb.com/mcp",
      "transport": "streamable-http"
    }
  }
}
```

When you first use the MCP server, you'll be prompted to authorize Claude to access your SerenAI account via OAuth 2.1.

**A Seren Employee's own tools:**

In OAuth hosting mode, the server also serves `/employees/<page_slug>`. Use the `mcp_url` returned by the managed agent template catalog rather than constructing an address from its template slug. These addresses use the same Seren account authorization as `/mcp`.

Each address exposes `give_task`, `get_report`, `hire`, and the template's declared tools under `task_<name>`. Save the job ID returned by a task call and pass it to `get_report` to retrieve the result. Hiring requires the user's approval, `confirm: true`, and an IANA timezone. Mail-connected templates also require the provider and OAuth connection ID; templates permitting multiple hires require a hire name. Read the advertised tool schema for the selected template before calling it.

Task calls select the sole hire automatically. When several hires match, supply `deployment_id`; explicit IDs must identify one of your hires of that Employee. The built-in `give_task` accepts `text` and optional `deployment_id`. Publisher-declared tools use `task_<name>` and accept their original inputs inside an `arguments` object, with optional `deployment_id` alongside it. This keeps the hire selector separate from any publisher field with the same name.

For a declared `research` tool whose original input is `{"topic":"quarterly results"}`, call `task_research` with `{"arguments":{"topic":"quarterly results"}}`. To select one of several hires, add its ID as a top-level `deployment_id`. Read-only mode permits listing and reports but refuses hiring and task dispatch.


#### Method 2: Using the Local Server

If you need to run the MCP server locally (for development or offline use):

**Using the Claude CLI:**

```bash
# With the unified CLI binary
claude mcp add seren seren mcp start

# With custom API key
claude mcp add seren seren mcp start --env API_KEY=seren_...
```

**Manual configuration:**

```json
{
  "mcpServers": {
    "seren": {
      "command": "seren",
      "args": ["mcp", "start"],
      "env": {
        "API_KEY": "seren_..."
      }
    }
  }
}
```

After adding the server configuration, restart Claude Desktop and use Seren MCP from your conversations.

## Usage Examples

Once configured, you can ask Claude to:

- "Deploy a managed seren-agent for triage, then show me its revision history."
- "Show all cloud deployments waiting for approval and summarize what each run wants to do."
- "Approve this run after you inspect the pending approval details."
- "Deploy this tar.gz deployment bundle to Seren Cloud and return the deployment id."
- "Request access to my Seren Passwords vault, then retrieve the approved API key for the staging deploy."
- "Fetch skill docs for this publisher before calling its tools."
- "List MCP tools exposed by a publisher before calling it."
- "List my SerenDB projects and tell me which branch is production."
- "Create a development branch for this migration and give me a pooled connection string."
- "Run this SQL query on the analytics database: SELECT * FROM users LIMIT 10."
- "List my Seren Storage buckets, upload this generated CSV to the customer-exports bucket, and delete the old export by key."
- "Find a publisher that can answer this task, estimate the cost, and call it if the prepaid balance is enough."

### Publisher OAuth Account Selection

Publishers with `requires_user_oauth` use connections authorized by the current user. Assistants can inspect the provider account email or user ID instead of guessing which identity a publisher call will use.

1. Call `list_user_oauth_connections` to inspect connection IDs, provider identities, validity, and defaults.
2. If no connection exists, call `list_user_oauth_providers`, then `start_user_oauth_connection` with an allowed redirect URI and ask the user to open `authorization_url`. Keep the returned `state`; after the provider callback, call `consume_user_oauth_connection_result` with that state to obtain the exact new connection. The result can be consumed once within 10 minutes of the callback. Restricted Seren API keys cannot start connections or consume consent results. If either tool returns that refusal, ask the user to run `seren oauth connect <provider_slug>` in a terminal where the CLI is signed in through the browser with `seren auth login` (the same restricted API key will not work), then call `list_user_oauth_connections` to pick up the new connection. Pass the original `provider_slug` when consuming a result so any refusal can name the right CLI command.
3. Pass `connection_id` to `call_publisher`, `list_mcp_tools`, or `list_mcp_resources` when a workflow requires an exact account. Use `set_default_user_oauth_connection` when selector-less calls should use that account by default.
4. For a managed deployment, set `oauth_connection_id` on each publisher `tool_ref` that must remain bound to an exact account. The runtime rejects a different per-call connection ID.

OAuth consent remains a human action. These tools expose connection metadata and selection controls but never return provider tokens.

### Employee Owner Tools

Use `create_seren_agent_template_deployment` to create a managed agent deployment from a published template with an existing OAuth connection and an IANA timezone. `get_seren_agent_template_stats` reads aggregate work hours, skill count, and update time. Creating the deployment provisions paid infrastructure and requires user approval. An Owner or Admin can attach up to three of the organization's own SerenDB databases to a hire, each read-only or read-write, through `request.databases`, after the Owner explicitly approves each one. `list_seren_agent_deployments` and `get_seren_agent_deployment` return the owner view for hired Employees. `rebind_seren_agent_connection` switches the owner connection and resets browser sign-ins when the connection changes.

| Task | Tools |
|------|-------|
| State and weekly check-ins | `get_seren_agent_state`, `update_seren_agent_checkins` |
| Read a hire's sale records and the replies the seller sent to a sale's order email, with the files kept from them (the managed agent records the seller's answer when you tell it) | `list_seren_agent_deployment_sales`, `get_seren_agent_deployment_sale`, `list_seren_agent_deployment_sale_replies` |
| Work and owner ratings | `list_seren_agent_work_items`, `create_seren_agent_work_feedback` |
| Review skill changes | `list_seren_agent_skill_proposals`, `approve_seren_agent_skill_proposal`, `reject_seren_agent_skill_proposal`, `undo_seren_agent_skill_proposal` |
| Review publisher access requests | `list_seren_agent_publisher_access_requests`, `decide_seren_agent_publisher_access_request` |
| Read and decide the Employer agreement on a hire (confirm with your user first) | `get_seren_agent_employer_agreement`, `decide_seren_agent_employer_agreement` |
| Publisher grants | `list_seren_agent_publisher_grants`, `add_seren_agent_publisher_grant`, `revoke_seren_agent_publisher_grant` |
| Standing approvals | `list_seren_agent_publisher_allowances`, `revoke_seren_agent_publisher_allowance` |
| Browser sign-in | `get_active_seren_agent_browser_handoff`, `create_seren_agent_browser_handoff_ticket` |
| Check an uploaded bundle without publishing | `check_seren_agent_template_bundle` |
| Generate a full-length picture or a new look (state the API price and get approval first) | `generate_seren_agent_template_avatar` |
| List an Owner's Employee files and release settings (withheld files are refused) | `list_seren_agent_template_files` |
| Read one file's text by its exact bundle path (withheld files are refused) | `get_seren_agent_template_file` |
| Create an unpublished draft Employee | `create_seren_agent_template_draft` |
| Inspect owned templates and profiles | `list_organization_seren_agent_templates`, `get_seren_agent_template_profile` |
| Read an owned managed agent's run timelines | `list_seren_agent_template_runs`, `get_seren_agent_template_run` |
| List where hires of your organization's published Employees are failing | `list_seren_agent_owner_problems` |
| Edit the catalog profile, rename the Employee, or change the listing preference | `update_seren_agent_template_profile`, `update_seren_agent_template_listing` |
| Upload, replace or remove the full-length picture (accepts `image_base64` or `image_object`) | `upload_seren_agent_template_avatar`, `delete_seren_agent_template_avatar` |
| Start and complete a signed intro video upload | `create_seren_agent_template_intro_video_upload`, `complete_seren_agent_template_intro_video_upload` |
| Inspect video progress and edit captions or the still | `get_seren_agent_template_intro_video`, `set_seren_agent_template_intro_video_captions`, `set_seren_agent_template_intro_video_poster` |
| Publish, discard a draft or remove the first live video | `publish_seren_agent_template_intro_video`, `discard_seren_agent_template_intro_video_draft`, `delete_seren_agent_template_intro_video` |
| Reorder live intro videos or remove a selected live video by ID | `reorder_seren_agent_template_intro_videos`, `delete_seren_agent_template_intro_video_by_id` |
| Ask Seren to review a rejected template again | `request_seren_agent_template_review` |
| Pay Seren to build an Employee (confirm price first; bought SerenBucks only) | `create_seren_agent_build_order` |
| Follow a build's stage, time left and requests | `get_seren_agent_build_order` |
| Request a build refund and move ownership to Seren (confirm first) | `request_seren_agent_build_refund` |
| Offer an Employee to another organization (confirm first; recipient must accept within seven days) | `transfer_seren_agent_template` |
| Publish a template release | `publish_seren_agent_template_release` |
| Preview publishing an Employee release from a managed deployment | `preview_seren_agent_deployment_publication` |
| Publish an Employee release from a managed deployment | `publish_seren_agent_deployment` |
| Manage approved CI release sources | `list_seren_agent_release_sources`, `approve_seren_agent_release_source`, `approve_seren_agent_managed_agent_release_source`, `update_seren_agent_release_source`, `revoke_seren_agent_release_source` |
| Review and decide held Employee releases | `list_seren_agent_held_releases`, `approve_seren_agent_held_release`, `refuse_seren_agent_held_release` |
| Inspect or set template service fees | `get_seren_agent_template_run_fee`, `set_seren_agent_template_run_fee`, `list_seren_agent_template_run_fee_changes` |
| Read, set or remove a template's Employer agreement offer; read its changes and acceptances (confirm a change first) | `get_seren_agent_template_employer_agreement`, `set_seren_agent_template_employer_agreement`, `remove_seren_agent_template_employer_agreement`, `list_seren_agent_template_employer_agreement_changes`, `list_seren_agent_template_employer_agreement_acceptances` |
| Manage your published add-ons: list them with price, buyers and earnings, reword a listing, set a price, upload a picture, read price history, publish a release | `list_seren_agent_addons`, `update_seren_agent_addon_listing`, `set_seren_agent_addon_price`, `upload_seren_agent_addon_thumbnail`, `list_seren_agent_addon_price_changes`, `publish_seren_agent_addon_release` |
| Show or hide public add-ons on an Employee you own | `list_seren_agent_template_addons`, `set_seren_agent_template_addon_visibility` |
| Plan Employee events: list, read with delivery counts, create, change, delete a draft, preview the announcement and its recipient count, publish, cancel | `list_seren_agent_events`, `get_seren_agent_event`, `create_seren_agent_event`, `update_seren_agent_event`, `delete_seren_agent_event`, `preview_seren_agent_event`, `publish_seren_agent_event`, `cancel_seren_agent_event` |
| Read Employers who agreed to share their name and email, for private events | `list_seren_agent_employer_contacts` |
| Read what an organization has earned from the Employees and add-ons it sells, including amounts available to collect, pending and paid out, and its share of each payment for a sale record, with the date it can be collected | `get_organization_earnings`, `list_organization_sale_record_payments` |
| List the sales of the managed agents an organization publishes | `list_organization_managed_agent_sales` |

A managed agent release source, approved with `approve_seren_agent_managed_agent_release_source`, has three optional settings: `profile_approved_templates` lists the slugs on `templates` that the source may manage (profile, picture, fixed task fee and listing); `new_templates_per_day` is how many new managed agent template slugs the source may add for itself each UTC day (1 to 1000); and `access_reference_template` is the slug on `templates`, already released by the organization, whose current release every managed agent the source adds is built from, required with `new_templates_per_day`.

Owner tools accept the Employee owner's session or user API key; agent keys and organization work contexts cannot act as the owner. Adding publisher grants and starting API-key credential setup require a signed-in user session. Credential approval and browser sign-in remain human actions. Show returned Seren Passwords launch URLs and one-use browser viewer tickets only to the owner; viewer tickets expire after 60 seconds. For `publish_seren_agent_template_release`, an Owner or Admin of the publishing organization releases while signed in (`seren auth login`), with no API key, and a pipeline releases through a release source. Listing release sources and listing, approving or refusing held releases require a built-in Owner or Admin using a signed-in user session or unrestricted user API key; approving, updating or revoking a release source requires a signed-in user session. MCP approves signed-run CI and managed agent release sources only and never creates release keys. Before calling `approve_seren_agent_held_release`, list held releases, show the Owner or Admin the listed access changes and pass the exact `changes_fingerprint` from that listing. Fee inspection, updates, and history require the publishing organization's built-in Owner using an unrestricted direct credential. Event and Employer contact tools require the publishing organization's built-in Owner; Admins and Editors are refused. Publishing emails every Employer of the assigned Employees (only the invited Employer for a private event, set with `invited_contact_id`), and an event reaches an Employer's calendar only when that Employer asks for it in the conversation. A `meeting` of `google_meet`, `microsoft_teams` or `zoom` is created on the Owner's connected account at publication; Seren's meeting refusals (`managed_agent_event_teams_unavailable`, `managed_agent_event_zoom_unavailable`, `managed_agent_event_meeting_sign_in_needed`, `managed_agent_event_meeting_refused`, `managed_agent_event_meeting_unavailable`) come back with their codes.

Media tools require the publishing organization's built-in Owner with an unrestricted direct credential. Picture uploads take `file_name`, `content_type` (`image/png`, `image/jpeg` or `image/webp`), and either `image_base64` or `image_object` (a confirmed Seren Storage object), up to 5 MiB (at least 800 pixels wide, width/height 0.64–0.70). Pass a large picture as `image_object` instead of `image_base64`. For video, create an upload, send exactly the declared bytes to the returned signed URL using its method and headers before `expires_at`, and complete it with `upload_id`. Videos are portrait from 9:16 to 2:3 (width ÷ height 0.54 to 0.70, for example 1080 × 1920 or 1080 × 1620), 5-60 seconds long; sound is optional. Poll status for processing, refusal codes and captions; Owner-admitted automatic caption drafting may incur charges when the video has speech. Captions are optional: correct or supply plain WebVTT captions if you want them, select a still with `at_ms`, wait until ready, then publish. A live video reports `has_captions` and `shape` (`9:16` or `2:3`); without captions, its `captions_url` returns an empty WebVTT file. Publication replaces the first live video by default, or adds one if none exists. Discarding targets the current draft; removing a live video leaves the draft intact. Core's ownership, suspension, size, shape and media-state refusals pass through with their codes.

A published template with a full-length picture is listed unless its Owner turns listing off or Seren rejects or suspends it. The template list includes each template's review state and any rejection reason. Turning listing off refuses new hires while existing hires continue. Profile, listing, and review changes require the publishing organization's built-in Owner with an unrestricted credential. A profile request changes only named fields: omitted fields remain unchanged, `null` resets nullable settings, and an empty list clears that list. Lists and pronouns cannot be `null`. A profile request that sets `display_name` (1-255 characters, never `null`) renames the Employee without changing the template slug. Set `page_slug` separately to change the public page address. A rename costs $1.00 in SerenBucks from the caller's own wallet, which bonus SerenBucks can pay, and the old name is retired: no Owner can choose it again. Agents should confirm the new name and the charge with their user first. Seren's refusals come back unchanged, including `managed_agent_template_name_retired` and `InsufficientPaymentBalance`.

`update_organization` changes the organization name or public store address through a nested `request`; at least one must be supplied. The organization name is its public publisher name; there is no separate publisher-name field. For example, `{"organization_id":"<id>","request":{"public_handle":"daertho"}}` sets `https://serendb.com/stores/daertho` without changing the name. Handles must be unique and contain 2-64 lowercase letters, digits, or single hyphens, with no leading or trailing hyphen; Seren names are reserved. Changing the handle retires the old address. This tool requires a built-in Owner using an unrestricted credential of the organization and is blocked by read-only mode.

Review an exact proposal before approving it. Undo applies only to the most recently applied proposal while its applied revision remains active. Use a stable optional `idempotency_key` when retrying a work rating. Runtime state writes, work recording, access requests, allowance checks, proposal submission and browser handoff creation or settlement belong to the Employee runtime and are not ordinary owner MCP tools.

### Owner model credentials

An Owner can run their Employees on their own model keys or ChatGPT plan, and let chosen Employers use them, with caps on what that costs the Owner. Amounts are USD atomic units (1,000,000 = $1); a null cap is unlimited.

| Task | Tools |
|------|-------|
| Sign in with ChatGPT: show the user `user_code` and `verification_url`, then poll until `connected` or `expired` | `start_chatgpt_sign_in`, `get_chatgpt_sign_in` |
| Read, attach in failover order, or detach an Employee's Owner model credentials | `get_seren_agent_template_model_credentials`, `set_seren_agent_template_model_credentials`, `detach_seren_agent_template_model_credentials` |
| Read or switch the model an Employee's hires run: a Seren Private Model with its backup models, or a Seren Models model optionally held to one provider (`seren_models`, `model_provider`) | `get_seren_agent_template_model`, `update_seren_agent_template_model` |
| Allow or stop one Employer, or every Employer without its own grant, using the Owner's credentials, with daily and monthly caps | `list_owner_model_grants`, `update_owner_model_grant`, `update_everyone_owner_model_grant` |
| Read or set the Owner's monthly model budget and the time zone of daily caps | `get_owner_model_budget`, `update_owner_model_budget` |
| Read Owner-funded spend per Employer against its caps | `get_owner_model_spend` |

These tools accept the Owner's session or user API key; agent keys and organization work contexts are refused, and Core refuses anyone but the Owner. Entering the sign-in code is a human action, and no tool returns provider tokens. Writes are blocked in read-only mode. A hire uses the Owner's credentials only while its Employer's grant is active and no cap or budget is reached; otherwise its calls run on Seren's model at the Employer's cost.

### Approval Inbox

Call `list_cloud_approval_inbox` to inspect tool calls, blocked egress, and other pending requests across deployments. For publisher holds, inspect the exact request and reviewed operation binding, and display request values and message bodies as text. After user approval, call `decide_cloud_approval_inbox_entry` for that single `entry_id` with `approve`, `deny`, or `allow_always`. Standing approval is available only when the entry's `allow_always` permits it and can be bounded by a lease whose `action` is the held operation ID, whose `specific` capability lists only that ID, and which has no `parent_lease_ref`. Publisher email sends require individual approval. A publisher hold without its exact request cannot be approved.

### Saved Cards and Automatic Reload

Use `list_saved_payment_methods`, `start_saved_payment_method_setup`, `add_saved_payment_method`, and `delete_saved_payment_method` to manage saved payment methods. Hosted setup returns a URL where the user enters card information directly with the payment provider. `get_wallet_reload_settings` reads reload preferences and `update_wallet_reload_settings` enables or disables future automatic charges. Enabling requires user approval, a default saved payment method, a reload amount and a monthly cap at least as large as that amount. Disabling omits amount and cap. Eligible accounts can claim bonuses with `claim_wallet_signup_bonus` and `claim_wallet_payment_method_bonus`. All mutations respect MCP read-only mode.

### Account Tools

Hosted MCP exposes account profile and avatar operations without exposing password or OAuth token-grant material as tool arguments.

- `get_seren_link_status` reads your Seren Link state (`none`, `off`, `unreachable` or `reachable`) and returns the installation page, https://serendb.com/seren-link. Seren Link lets your Employees reach websites through your own browser.
- `get_current_user` reads the authenticated user's profile
- `update_current_user_profile` updates the display name or avatar URL, accepts an empty `avatar_url` to clear it, and requires a user session
- `list_current_user_organization_memberships` lists active memberships with the user's role; organization-bound API keys return only their organization
- `get_current_user_avatar` and `get_user_avatar` return the normalized avatar as MCP image content rather than a base64 string inside a JSON result
- `upload_current_user_avatar` uploads base64-encoded image data for normalization and requires a user session

The mutating account tools respect read-only mode. Hosted MCP rejects them when the request carries an API key, and the API rejects any credential without user-session authority.

Recovery-email changes remain interactive CLI or SDK operations because they require the user's current password. OAuth authorization-code and refresh-token exchange remain transport authentication operations rather than MCP tools.

### Seren Passwords Tools

Seren Passwords lets agents use credentials without pasting secrets into prompts or committing them into project files. Hosted MCP uses browser consent to create a scoped agent identity, and local MCP can unlock a vault from the user's machine. Vault owners can require approvals for sensitive reads, grant or revoke memberships, rotate vault keys, and inspect audit logs.

Typical hosted flow:

1. Call `passwords_request_access` to create a short-lived browser consent URL.
2. Open the returned URL and approve the vaults the hosted MCP agent may access.
3. Call `passwords_grant_status` until it returns `granted`. `approval_finishing` means the owner approved but Seren Passwords is still applying the grant; call it again. `passwords_request_access` preserves this approval, including with `force=true`, until the grants are applied. If the request ID is lost, `passwords_request_access` finalizes an approved request before doing anything else.
4. Use `passwords_vaults_list`, `passwords_items_list`, and `passwords_item_get` directly, or call them through `call_publisher` with publisher `seren-passwords`.

Built-in helper tools:

- `passwords_request_access` starts hosted access setup and returns a consent URL
- `passwords_grant_status` checks and finalizes the hosted access request
- `passwords_vaults_list` lists vaults available to the current agent/session
- `passwords_items_list` lists decrypted item metadata in a vault
- `passwords_item_get` retrieves one item, with reveal behavior controlled by the tool parameters

Local MCP mode also exposes vault administration and migration tools, including vault create/archive/rotate, item create/update/delete/restore, encrypted attachments, approvals, memberships, invitations, shares, audit verification, import/export, and agent identity provisioning.

`passwords_approvals_list` and `passwords_approval_approve` cover vault and item requests. For a copy request, choose the vault and items to share in Seren Passwords.

Rust callers of the `seren_mcp` crate approve a setup with `approve_deployment_setup_locally`, which replaces `approve_managed_agent_setup_locally` and takes the deployment ID between the organization and setup IDs. It checks that the setup belongs to that deployment before using it.

Attachment uploads accept empty base64 content for an empty file. Omit `content_type` or pass null when the type is unknown; an explicitly empty string is rejected. Attachment results and plaintext exports use `content_type: null` for absent metadata. Imports accept null, an omitted field, or a nonempty string, and existing nonempty content types remain readable. Importing an export with absent content types requires a client that supports nullable attachment metadata.

### Seren Memory Tools

Seren Memory tools let assistants search and hydrate private context, recall and store memories, learn verified error fixes, ingest source-managed rich documents, append and inspect revisions, change lifecycle status, retain and export conversation sources, inspect timelines, manage memory relationships, and read governed organizational knowledge. `seren_memory_remember`, `seren_memory_learn_from_error`, `seren_memory_ingest_document`, and `seren_memory_process_conversation` may replace or supersede existing content and are marked destructive; MCP read-only mode blocks them.

Organizational knowledge is available through `seren_memory_list_knowledge_domains`, `seren_memory_search_knowledge`, `seren_memory_open_knowledge_entity`, `seren_memory_list_knowledge_operations`, and `seren_memory_invoke_knowledge_operation`. Omitting `domain_id` selects the organization's default domain. Restricted domains require access for both the authenticated user and agent identity. Managed organization work context is removed from tool arguments before dispatch and forwarded to Core as a signed context header so its selected-domain and visibility limits apply to first-class tools.

`seren_memory_delete_memories_by_source` permanently removes retained sources and every memory derived from them. It requires `source_external_id`, `source_uri`, or both; `project_id` can narrow the deletion. The tool is marked destructive and is blocked by MCP read-only mode. The dedicated managed-turn capture and capture-status operations, human review transitions, private-memory promotion, and knowledge administration remain outside the MCP tool catalog. Review and promotion requests bind the decision to an explicit memory revision, and organization-selected candidates also bind review to their signed capture domain.

### Managed Agent Tools

The MCP server also exposes first-class tools for managed `seren-agent` deployments. Use these when you want prompt-defined cloud agents without uploading a code bundle. Seren Employees is the product name for managed `seren-agent` deployments that run on Seren Cloud with a stable role, instructions, tools, approvals, and lifecycle.

See the [Seren Employee configuration guide](https://docs.serendb.com/guides/configure-a-managed-employee) for the full model and CLI equivalents.

Managed-agent Seren Passwords setup remains human-authorized. Its setup, status, and apply tools require a signed-in OAuth user session; API keys and agent identities cannot approve or mint their own persistent credential binding.

The onboarding tools operate a server-owned resource. They do not implement a separate assistant workflow or accept credentials. An assistant can help assemble a typed draft and explain the preview, but it must preserve explicit entry-mode, model, account, approval, and apply decisions. Core remains authoritative for validation, optimistic revisions, idempotency, deployment fencing, operation receipts, and recovery.

- `list_managed_agent_onboardings` and `get_managed_agent_onboarding` inspect durable state; use `get` to resume after interruption or an uncertain response
- `create_managed_agent_onboarding` creates a typed draft with a stable idempotency key and does not deploy an employee
- `update_managed_agent_onboarding` replaces editable draft fields at an exact expected revision
- `preview_managed_agent_onboarding` returns the exact desired `AgentSpec`, model selection, effective policy, and source revision for review
- `apply_managed_agent_onboarding` is marked destructive because it can create paid infrastructure; invoke it only after explicit user review and bind it to the preview source revision and a stable idempotency key
- `cancel_managed_agent_onboarding` is marked destructive and cannot undo an already-confirmed deployment or other side effect

Create and update are write tools but are not marked destructive because they only create or replace an unapplied draft. Apply requires managed-deployment create authority. Update and cancel require managed-deployment update authority. Agent credentials cannot perform these mutations. Read-only MCP mode blocks every onboarding mutation. Raw credentials never belong in an onboarding tool call; a user-managed model selection proceeds through the existing proposal-bound Seren Passwords tools after baseline deployment.

- `deploy_seren_agent` deploys a managed prompt-based agent; its optional `llm_connection` names a Seren Private Model, or the Owner's Codex or provider-keys credentials by `seren-secrets://` reference or ChatGPT sign-in, never a key
- `get_seren_agent_deployment` returns standalone deployment detail or the restricted owner view for a template deployment
- `start_seren_agent_passwords_setup` starts or resumes the human-authorized Seren Passwords field-mapping flow and returns a fresh browser launch URL with the setup's current `status`; matching nonterminal setups retain their setup ID and report an approval already in progress, while changed requirements replace only setups without a completed approval. Treat that short-lived bearer URL as sensitive and never send it to another tool or third party
- `approve_seren_agent_passwords_setup` approves field mappings from a local MCP after `passwords_unlock`. Supply `deployment_id`, `setup_id` and `mappings` (one `environment_name`, `vault_id`, `item_id` and `field` for each requested name). Local handoff retires the setup link. The approval is signed only after the payload from Seren Passwords matches the one built locally. Use the launch URL for hosted MCP, vault creation or vault access.
- `get_seren_agent_passwords_setup_status` reads Core's status and consume-failure reason even before an approval request exists, and identifies the apply tool for an approved setup without exposing credential or mapping identifiers
- `cancel_seren_agent_passwords_setup` takes `organization_id` and `setup_id` and cancels an abandoned setup for its signed-in requester; completed approvals prevent cancellation. Start again after cancellation to obtain a new setup. Core's recovery routes and Seren Passwords guarded cancellation must be deployed first
- `apply_seren_agent_passwords_setup` attaches an approved base-manifest identity, policy result, and exact field mapping through the revision-CAS update path; Core's original setup binding prevents proposal-bound setups from reaching this route
- `get_seren_agent_connector_binding_proposal` and `apply_seren_agent_connector_binding_proposal` read and apply the current connector proposal; supply its `connector_ref`, `proposal_id`, and approved `setup_id`
- `preview_seren_agent_model_credential_proposal` and `create_seren_agent_model_credential_proposal` propose a change to the Owner's model credentials: `configure` or `remove` the whole Codex or provider-keys connection, or `add_credential`, `remove_credential` and `reorder_credentials` on its ordered list. `auth_method` is `api_key`, `chatgpt_subscription` (with `oauth_connection_id`) or `{"provider_key": {"provider", "base_url", "prices"}}`. They send only names, references and sign-in IDs; a `secret_ref` must be a `seren-secrets://` reference, and the Owner enters keys in Seren Passwords. The returned `next_step` names `start_seren_agent_passwords_setup` with `model_credential_proposal_id` when keys are needed, or the apply tool without `setup_id` for a ChatGPT sign-in or a change that needs no new keys.
- `get_seren_agent_model_credential_proposal` and `apply_seren_agent_model_credential_proposal` read and apply the current model credential proposal; the read includes `credential_name`, `credential_order` and `approval_request_id`. Supply `proposal_id` and the approved `setup_id` when the proposal requires a Seren Passwords result. A ChatGPT sign-in, a reorder, an already-applied retry or a removal without remaining grants may omit `setup_id`.
- `list_seren_agent_deployment_revisions` shows immutable revision history
- `start_seren_agent_deployment` starts a managed deployment through the seren-agent lifecycle API
- `stop_seren_agent_deployment` stops a managed deployment through the seren-agent lifecycle API
- `delete_seren_agent_deployment` deletes a managed deployment through the seren-agent lifecycle API
- `preview_seren_agent_deployment_update` returns a resolved diff before mutation
- `update_seren_agent_deployment` applies the managed update, including explicit credential and Python-requirements replacement or clearing with revision preconditions; it passes `llm_connection` and `clear_llm_connection` to Core, which refuses Owner credential changes there and points to the model credential proposal tools
- `preview_seren_agent_deployment_rollback` previews a rollback diff
- `rollback_seren_agent_deployment` reverts to a prior revision

To replace a deployment's files with a bundle built from a repository, serialize the `AgentBundle` (set each file's `sha256` so Seren verifies its content), call `register_agent_bundle`, upload the bytes to the returned URL, then call `complete_agent_bundle_upload`. Pass the returned id to `patch_seren_agent_deployment_files` as `patch.deployment_bundle_id`. Its response can still be pending: poll `get_seren_agent_deployment_action` with the returned `request_id` until the action is `applied`, `failed` or `superseded`. Then confirm in `list_seren_agent_deployment_revisions` that the new revision's `deployment_bundle_id` and `code_bundle_hash` match the bundle you uploaded, and check `get_seren_agent_deployment_health`. For how skill scripts reach publishers and how to check a script's own result, see [Managed skill scripts](../cli/README.md#managed-skill-scripts).

### Cloud Activity Tools

Use these tools when you want an organization-wide operator view before drilling into one deployment.

- `get_cloud_overview` returns deployment counts, recent runs, and pending approvals in one response
- `list_all_cloud_runs` returns the global run feed across all deployments
- `list_pending_cloud_approvals` returns the global approval inbox
- `list_cloud_agents` returns the deployment inventory
- `deploy_cloud_agent` accepts either `deployment_bundle_id` or `deployment_bundle_content_base64`, registers/uploads the bundle when needed, and deploys by bundle id
- `get_cloud_deployment_bundle` returns uploaded bundle metadata without raw content

`deployment_bundle_content_base64` is an MCP tool-input convenience for clients that cannot pass a local file path; the Seren Cloud API still receives raw bundle bytes through the generated deployment-bundle upload endpoint.

Example `get_cloud_overview` parameters:

```json
{
  "runs_limit": 8,
  "approvals_limit": 8
}
```

Typical workflow:

1. Call `get_cloud_overview` to see whether anything is stuck or awaiting approval.
2. Use `list_pending_cloud_approvals` to inspect the approval queue in more detail.
3. Use `get_cloud_agent_run` or `cloud_agent_status` once you know which run or deployment needs attention.

Example `deploy_seren_agent` parameters:

```json
{
  "name": "Ops Router",
  "mode": "always_on",
  "template": "workflow_agent",
  "tool_presets": ["live_data", "publisher_actions"],
  "approval_policy": "allow_mutations",
  "model_policy": "balanced",
  "prompt": "Triage requests, use Seren publishers first, and delegate to approved remote agents when appropriate.",
  "model_id": "gpt-5",
  "allowed_remote_agent_origins": [
    "https://agents.seren.ai",
    "agents.internal"
  ]
}
```

`prompt` is an MCP convenience field. The server materializes it as the `SKILL.md` instruction in `workload.execution.bundle`; it does not send `prompt` or `system_prompt` as top-level Seren Agent API fields.

`allowed_remote_agent_origins` is optional. Leave it unset to disable remote A2A delegation entirely.

Managed deployments derive runtime tools from `tool_presets` and typed `tool_refs`. The `tool_definitions` returned by deployment detail are resolved read-only output and are not accepted in deploy or update requests.

### Limit Employee tools

An omitted `tool_presets` uses the template defaults; `tool_presets: []` selects no presets. An empty preset list alone does not isolate tools. Without `tool_allowlist`, the eight default tools remain available: `system_time`, `seren_publishers_suggest`, `seren_publishers_get`, `seren_mcp_list_tools`, `seren_mcp_read_resource`, `seren_publisher_request`, `seren_mcp_call_tool`, and `seren_schedule_run`. Memory and capability settings can also make the runtime add tools, such as memory and knowledge tools. Without an allowlist, `resolved_tools` names only declared tools, not those runtime additions.

`tool_allowlist` selects exact names, each listed once, from the tools the deployment would otherwise receive, including default and runtime-added tools; `resolved_tools` then also names each listed runtime tool. `[]` offers no tools. An allowlist requires an `always_on` deployment on the managed seren-agent runtime without a Codex model connection; deployments on the `cloudflare_worker` or `daytona` compute backend are refused. Connector tools cannot be listed. An omitted allowlist gives a new deployment every tool its configuration enables and keeps the current allowlist on update. Clearing it restores every tool the rest of the configuration enables. The allowlist limits which tools the model is offered; it is not a sandbox, and approved workload file and network access remain separate settings.

A skill's `allowed-tools` frontmatter is metadata describing pre-approved tools in the Agent Skills format. It does not restrict the Employee's callable tools. Check the server's resolved preview before applying a deployment; instructions asking the model to avoid tools are not a tool restriction.

`deploy_seren_agent` and `update_seren_agent_deployment` preserve an explicit `tool_presets: []` and accept `tool_allowlist`. The update tool accepts `clear_tool_allowlist: true` to remove the current restriction; it cannot be combined with `tool_allowlist`, including `[]`. The `capabilities` alias for `tool_presets` keeps the same empty-list semantics, and supplying both with different values is still refused.

For a `system_time`-only onboarding, put `tool_presets: []` and `tool_allowlist: ["system_time"]` in the typed draft's `deployment`, with `mode: "always_on"` and its required workload. Use `create_managed_agent_onboarding`, then `preview_managed_agent_onboarding` and confirm `data.effective_policy.resolved_tools` is `["system_time"]` and `data.effective_policy.allowed_publisher_operations` is `[]` before apply. The draft and preview preserve the authored allowlist. `test_seren_agent_draft_run` performs a real run rather than a policy preview.

```json
{"name":"Isolated clock","mode":"always_on","prompt":"Call system_time once.","tool_presets":[],"tool_allowlist":["system_time"]}
```

The JSON above is a `deploy_seren_agent` example that creates and starts a deployment. Use onboarding and its preview when the restriction must be checked before anything runs. To offer no tools during an update, send `tool_allowlist: []`. To restore the deployment's enabled tools, send `clear_tool_allowlist: true` instead. `preview_seren_agent_deployment_update` accepts the same fields and returns `data.proposed.tool_allowlist` and `data.proposed.resolved_tools` without changing the deployment. Read back `tool_allowlist` and `resolved_tools` with `get_seren_agent_deployment` to inspect the current configuration; an absent `tool_allowlist` means no allowlist is set.

Example `update_seren_agent_deployment` parameters for an eval gate:

```json
{
  "deployment_id": "dep_123",
  "eval_gate_set_id": "8c74c3cb-9fd0-45d7-972c-3ca0fe5b8b88",
  "eval_gate_max_age_seconds": 86400
}
```

Clear the gate:

```json
{
  "deployment_id": "dep_123",
  "clear_eval_gate": true
}
```

### Store Prepaid Tools

Use prepaid balance (fiat/Stripe) for store access:

- `get_prepaid_balance` - Check your prepaid balance summary (virtual wallet)
- `create_prepaid_deposit` - Create a prepaid deposit (returns provider client data)
- `call_publisher` - Run a SQL query, HTTP request, or MCP operation against a publisher

`call_publisher` accepts an optional `request_id` (UUID) for idempotency.

### Hosted Settlement Metadata

Successful hosted publisher calls can include Seren settlement details in the MCP result `_meta` object. Clients that enforce local spend limits can use `seren/settlementReceipt.receiptId` as the idempotent correlation key and `seren/settledCharge` as an immediate settled-cost hint. A receipt can be present without a settled charge while an asynchronous or streaming operation is still pending.

- `seren/settlementReceipt`: `{ "receiptId": "<uuid>" }`
- `seren/settledCharge`: `{ "micros": <integer>, "asset": "<symbol>" }`

Only trust this metadata when it comes from the configured hosted Seren MCP origin. Publisher content and metadata from arbitrary MCP servers are not settlement records.

### X402 Local Signing (Advanced)

For advanced users who want to pay for store data using cryptocurrency, you can configure a local wallet for x402 payments. This keeps your private key on your local machine - it never leaves your device.

**Setup:**

1. Set the `WALLET_PRIVATE_KEY` environment variable with your Ethereum private key:

    ```bash
    # In your Claude Desktop config or shell
    export WALLET_PRIVATE_KEY="0x..."
    ```

2. Configure spending thresholds in your config directory:

    - Linux/macOS: `~/.config/seren-mcp/signer.toml` (XDG, respects `$XDG_CONFIG_HOME`)
    - Windows: `%APPDATA%\seren-mcp\signer.toml`

    ```toml
    # Auto-approve payments under this amount (in USD)
    # Payments above this threshold will prompt for confirmation
    # Set to 0 to always prompt for confirmation
    auto_approve_limit = 0.10
    ```

3. The config file is auto-created with safe defaults on first use.

**How it works:**

- When you run a paid query and the publisher supports x402 payments, the MCP server will automatically sign the payment using EIP-712 typed data signing
- Payments under your `auto_approve_limit` are processed automatically
- Larger payments require explicit confirmation via the `confirm: true` parameter
- Your private key is NEVER sent to any server - all signing happens locally

**Security notes:**

- Only use x402 local signing with the local MCP server (`start` mode)
- The hosted server (`start:server`) disables local wallet for security
- Your private key is never logged, even in debug mode
- Consider using a separate wallet with limited funds for x402 payments

## Commands

```bash
# Start in stdio mode (Claude Desktop / local)
seren mcp start

# Start in HTTP mode with simple bearer auth
seren mcp start:http

# Start in HTTP mode with OAuth 2.1 (hosted)
seren mcp start:server

# Show help
seren mcp --help

# Show version
seren --version
```

## Running Against a Local API

If you're running your own API backend (e.g., for self-hosted deployments or development), you can point the MCP server at it.

### Option 1: HTTP with OAuth (Full Authentication)

This mode runs the MCP server with full OAuth 2.1 authentication against your local API.

**Requirements:**
- PostgreSQL database for MCP token storage
- Local API running with OAuth support

**Quick start with Make:**

```bash
make mcp-dev
```

This will:
- Create an MCP database (using PostgreSQL on port 55433)
- Start the MCP server on port 3100
- Connect to the API at `http://localhost:8080`

**Manual setup:**

```bash
# Set environment variables
export API_URL=http://localhost:8080           # Your API server
export OAUTH_REDIRECT_URL=http://localhost:8080
export PUBLIC_URL=http://localhost:3100        # MCP server URL
export DATABASE_URL=postgresql://user:pass@localhost:5432/mcp_db
export JWT_SECRET=your-secret-at-least-32-bytes-long
export HOST=0.0.0.0
export PORT=3100

# Start with OAuth
seren mcp start:server
```

**Add to Claude Code:**

```bash
# Add globally (available in all projects)
claude mcp add --scope user --transport http seren-local http://localhost:3100/mcp

# Or add to current project only
claude mcp add --scope project --transport http seren-local http://localhost:3100/mcp
```

Or manually in your config:

```json
{
  "mcpServers": {
    "seren-local": {
      "url": "http://localhost:3100/mcp",
      "transport": "http"
    }
  }
}
```

When Claude connects, it will trigger the OAuth flow against your local API.

### Option 2: stdio Mode (Simple, API Key Required)

If you have an API key from your local API, you can run in stdio mode without needing a separate database.

**Add to Claude Code:**

```bash
# Add globally (available in all projects)
claude mcp add --scope user seren-local seren mcp start \
  --env API_KEY=your-api-key \
  --env API_URL=http://localhost:8080

# Or add to current project only
claude mcp add --scope project seren-local seren mcp start \
  --env API_KEY=your-api-key \
  --env API_URL=http://localhost:8080
```

Or manually in your config:

```json
{
  "mcpServers": {
    "seren-local": {
      "command": "seren",
      "args": ["mcp", "start"],
      "env": {
        "API_KEY": "your-api-key",
        "API_URL": "http://localhost:8080"
      }
    }
  }
}
```

**Running from source:**

```json
{
  "mcpServers": {
    "seren-local": {
      "command": "cargo",
      "args": ["run", "--package", "seren-cli", "--", "mcp", "start"],
      "cwd": "/path/to/seren",
      "env": {
        "API_KEY": "your-api-key",
        "API_URL": "http://localhost:8080"
      }
    }
  }
}
```

### Option 3: HTTP with Bearer Token

For testing without OAuth, you can use simple bearer token authentication:

```bash
export API_KEY=your-api-key
export API_URL=http://localhost:8080
export AUTH_TOKEN=your-bearer-token
export PORT=3100

seren mcp start:http
```

**Claude Code configuration:**

```json
{
  "mcpServers": {
    "seren-local": {
      "url": "http://localhost:3100/mcp",
      "transport": "http",
      "headers": {
        "Authorization": "Bearer your-bearer-token"
      }
    }
  }
}
```

## Development

### Building from Source

```bash
# Clone the repository
git clone https://github.com/serenorg/seren.git
cd seren

# Build the unified CLI binary
cargo build --release --package seren-cli

# Run locally
./target/release/seren mcp start:http
```

### Building Docker Image

```bash
# Build from repository root
docker build -f docker/mcp.Dockerfile -t seren-mcp .

# Run the hosted container
docker run -p 8080:8080 \
  -e DATABASE_URL="postgres://..." \
  -e PUBLIC_URL="https://mcp.example.com" \
  -e JWT_SECRET="replace-with-32-byte-secret" \
  -e OAUTH_TOKEN_ENCRYPTION_KEYS="replace-with-32-byte-secret" \
  seren-mcp
```

### Running Tests

```bash
cargo test --package seren-mcp
cargo test --package seren-cli
```

### Building with Telemetry (Production)

For hosted deployments with OpenTelemetry support:

```bash
cargo build --release --package seren-cli --features telemetry
```

## Architecture

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│  Claude/AI      │────▶│  Seren MCP      │────▶│  SerenAI API    │
│  Assistant      │◀────│  Server         │◀────│  (api.serendb)  │
└─────────────────┘     └─────────────────┘     └─────────────────┘
        │                       │
        │                       ▼
        │               ┌─────────────────┐
        │               │  OAuth Flow     │
        │               │  (User Auth)    │
        │               └─────────────────┘
        │                       │
        ▼                       ▼
┌─────────────────────────────────────────────────────────────────┐
│                        SerenDB Platform                          │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐    │
│  │ Projects  │  │ Branches  │  │ Databases │  │ Endpoints │    │
│  └───────────┘  └───────────┘  └───────────┘  └───────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

## Security

- OAuth 2.1 with PKCE for secure authentication
- Upstream OAuth tokens are encrypted at rest in Postgres (set `OAUTH_TOKEN_ENCRYPTION_KEYS`)
- Tokens are refreshed automatically
- All API communication uses TLS encryption
- Refresh tokens are never stored in plaintext (SHA-256 hashes only)

## Troubleshooting

### "Connection refused" error

Ensure the MCP server is running and accessible:

```bash
curl http://localhost:3000/readyz
```

### OAuth authentication fails

1. Verify your OAuth client ID is correct
2. Check that the authorization URL is accessible
3. Ensure your browser can open the OAuth popup

### Claude doesn't see the server

1. Restart Claude Desktop after configuration changes
2. Check the MCP server logs for errors
3. Verify the configuration file syntax is valid JSON

## Support

- Documentation: https://docs.serendb.com/mcp
- Issues: https://github.com/serenorg/seren/issues
- Discord: https://discord.gg/jseg7q4KS7

## License

MIT License - see [LICENSE](../LICENSE) for details.
