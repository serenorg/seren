# Seren CLI

Command-line interface for managing SerenAI from a terminal, script, CI job, or coding agent.

The `seren` binary is the operational interface for SerenDB and the surrounding agent platform. Use it to deploy Seren Employees and other managed agents on Seren Cloud, provision encrypted vault access for agents, install skills, configure model services, manage Postgres databases and supporting storage, and emit JSON for automation.

## What You Can Do

| Area | CLI workflows |
|------|---------------|
| Seren Employees and managed agents | Create and resume guided onboarding resources, review their exact desired deployment, deploy prompt-defined `seren-agent` services on Seren Cloud, manage revisions, start/stop deployments, configure tool and model policy, and roll back changes |
| Seren Cloud operations | Review cloud activity, approve or reject blocked runs, inspect artifacts/eval sets, manage schedules, and deploy agent bundles |
| Seren Passwords | Create encrypted vaults, store logins/API keys/secure notes, upload encrypted attachments, grant scoped agent identities, require approvals, audit access, and rotate vault keys |
| Skills and agent workspace support | Search/install skills, fetch generated skill docs, manage organization custom skills, configure private-model policy, and prepare workflows used by Seren Desktop employees and agents |
| Organizations and security | Manage members, invites, OAuth providers, IP allow lists, VPC endpoints, RBAC, sessions, audit logs, webhooks, billing, and operations |
| Agent automation | Use stable command groups, `-o json`, and saved context so coding agents can inspect state, make changes, and verify results without scraping the dashboard |
| SerenDB projects | Create projects, list branches, manage databases and roles, fetch direct or pooled connection strings, configure endpoints, and initialize `.env` files |
| Branching and recovery | Create development branches, restore a branch from a timestamp, compare schemas, set branch expiration, protect production branches, and reset or delete branches |
| Object storage | Browse Seren Storage buckets, upload/download objects, manage agent grants, and support files for Seren agents, employees, and applications |
| Publishers and payments | Discover publishers, call paid SQL/API/MCP integrations, estimate cost, manage prepaid balance, and prepare x402 payment flows |

## CLI vs MCP

Use the CLI when a human, script, CI job, or coding agent can run shell commands. Use the MCP server when an AI assistant should call Seren tools directly inside the assistant protocol. The same binary includes both interfaces:

```bash
seren projects list
seren -o json agent cloud overview
seren mcp start
```

## Installation

### From Source (Recommended)

```bash
git clone https://github.com/serenorg/seren.git
cd seren
cargo install --path cli
```

### From Git (No Clone)

```bash
cargo install --git https://github.com/serenorg/seren.git seren-cli
```

### Pre-built Binaries

Download pre-built binaries from GitHub Releases (tagged versions): https://github.com/serenorg/seren/releases

## Quick Start

Start with browser login for interactive use:

```bash
seren auth login
seren agent cloud overview
seren skills search issues
seren projects list
```

For automation, set an API key and request JSON output:

```bash
export SEREN_API_KEY=your_seren_api_key
seren -o json agent cloud overview
seren -o json projects list
```

Common first workflows:

```bash
# Deploy a managed prompt-based agent
seren agent deploy-prompt \
  --name "Ops Router" \
  --template workflow_agent \
  --tool-preset live_data,publisher_actions \
  --approval-policy allow_mutations \
  --model-policy balanced \
  --prompt "Triage requests, use Seren publishers first, and ask for approval before mutations."

# Create a vault and provision an agent identity with read access
VAULT_ID=$(seren -o json passwords vaults create --name "Production APIs" --requires-approval sensitive-only | jq -r '.vault_id // .id')
seren passwords agent provision --vault "$VAULT_ID" --access read --name "Claude ops agent" --expires-in-days 30

# Search reusable skills and model services
seren skills search browser
seren agent private-models list

# Review cloud activity across the organization
seren agent cloud overview
seren agent cloud approvals list --limit 20

# Create a project and an isolated branch for development
PROJECT_ID=$(seren -o json projects create --name my-project --region us-east-1 | jq -r '.id')
seren branches --project-id "$PROJECT_ID" create --name feature-auth

# Initialize an env file with a database URL
BRANCH_ID=$(seren -o json branches --project-id "$PROJECT_ID" list | jq -r '.data[] | select(.name == "feature-auth") | .id')
seren env init --project-id "$PROJECT_ID" --branch-id "$BRANCH_ID" --key DATABASE_URL --pooled
```

These examples use [`jq`](https://jqlang.org/) to save IDs in shell variables. In the command reference below, replace each `<...>` placeholder, such as `<project-id>`, with your own value before you run the command.

## Authentication

### OAuth Login (Recommended)

```bash
seren auth login
```

Opens your browser for secure OAuth authentication.

### API Key

```bash
# Set via environment variable
export SEREN_API_KEY=your_seren_api_key
seren projects list

# Or pass directly
seren --api-key your_seren_api_key projects list
```

### Check Status

```bash
seren auth status
seren me
```

### Account Profile and Recovery

```bash
seren profile update --name "Taylor Example"
seren profile update --avatar-url ""
seren profile upload-avatar ./avatar.png
seren profile download-avatar ./avatar.png
seren profile download-avatar ./teammate.png --user-id <user-id>
seren organization-memberships
seren auth recovery-email status
seren auth recovery-email set taylor.recovery@example.com
seren auth recovery-email verify <verification-token>
seren auth recovery-email remove
```

Recovery-email set and remove commands prompt for the current password without placing it in shell history.

`profile update`, `profile upload-avatar`, and `auth recovery-email status` require an interactive user session; an API key is rejected with HTTP 403. Passing an empty string to `profile update --avatar-url` clears the current avatar. Setting and removing a recovery email additionally require interactive password authentication. Organization memberships and avatar downloads accept either credential, and `auth recovery-email verify` consumes a single-use token and needs no credential at all.

## Commands

### Projects

```bash
seren projects list
seren projects get <project-id>
seren projects create --name my-project --region us-east-1
seren projects create --name my-project --region us-east-1 --psql  # connect via psql after creation
seren projects update <project-id> --name new-name
seren projects connection-uri <project-id>
seren projects connection-uri <project-id> --pooled --branch-id <id>
seren projects delete <project-id>
seren projects delete <project-id> --yes
```

### Branches

```bash
seren branches --project-id <id> list
seren branches --project-id <id> get <branch-id>
seren branches --project-id <id> create --name feature-branch
seren branches --project-id <id> create --name restore-branch \
  --parent <parent-id> --parent-timestamp "2025-01-15T10:00:00Z"
seren branches --project-id <id> create --name temp-branch --expires-in 7d
seren branches --project-id <id> create --name schema-branch --schema-only
seren branches --project-id <id> connection-string <branch-id>
seren branches --project-id <id> connection-string <branch-id> --pooled
seren branches --project-id <id> rename <branch-id> --name new-name
seren branches --project-id <id> set-default <branch-id>
seren branches --project-id <id> set-expiration <branch-id> --expires-at "2025-12-31T23:59:59Z"
seren branches --project-id <id> schema-diff \
  --base-branch-id <id> --compare-branch-id <id>
seren branches --project-id <id> reset <branch-id>
seren branches --project-id <id> restore <branch-id> \
  --source ^self --preserve-under-name backup \
  --timestamp "2025-01-15T10:00:00Z"
seren branches --project-id <id> delete <branch-id>
```

### Databases & Roles

```bash
# Databases
seren databases --project-id <id> --branch-id <id> list
seren databases --project-id <id> --branch-id <id> create --name mydb
seren databases --project-id <id> --branch-id <id> delete <db-id>

# List all databases across projects
seren database list
seren database list --project-id <id>

# Roles
seren roles --project-id <id> --branch-id <id> list
seren roles --project-id <id> --branch-id <id> create --name myrole
seren roles --project-id <id> --branch-id <id> reset-password --id <role-id> --password newpass
seren roles --project-id <id> --branch-id <id> reveal-password --name <role-name>
seren roles --project-id <id> --branch-id <id> delete <role-id>
```

### Endpoints

```bash
seren endpoints --project-id <id> --branch-id <id> list
seren endpoints --project-id <id> --branch-id <id> create \
  --name my-endpoint --compute-unit medium
seren endpoints --project-id <id> --branch-id <id> create \
  --name my-endpoint --autoscaling-min 1 --autoscaling-max 4
seren endpoints --project-id <id> --branch-id <id> update <endpoint-id> \
  --autoscaling-min 2 --autoscaling-max 8
seren endpoints --project-id <id> --branch-id <id> suspend <endpoint-id>
seren endpoints --project-id <id> --branch-id <id> start <endpoint-id>
seren endpoints --project-id <id> --branch-id <id> restart <endpoint-id>
seren endpoints --project-id <id> --branch-id <id> health <endpoint-id>
seren endpoints --project-id <id> --branch-id <id> metrics <endpoint-id>
seren endpoints --project-id <id> --branch-id <id> delete <endpoint-id>
```

### Seren Passwords

Use Seren Passwords when an agent needs credentials without copying them into prompts, shell history, or plaintext config files. Vaults can store logins, API keys, secure notes, and encrypted attachments. Agent identities can be granted read/write access to specific vaults and revoked later.

```bash
# Vaults
seren passwords vaults list
seren passwords vaults create --name "Production APIs" --requires-approval sensitive-only
seren passwords vaults update <vault-id> --name "Production Integrations"
seren passwords vaults rotate initiate <vault-id>
seren passwords vaults rotate complete <vault-id>

# Items
printf "%s" "$API_TOKEN" | seren passwords items create-api-key \
  --vault-id <vault-id> --title "Stripe API" --key-stdin --credential-kind api_key \
  --tag production --tag billing --sensitive
seren passwords items create-login \
  --vault-id <vault-id> --title "Admin console" --username ops@example.com \
  --password-stdin --url https://admin.example.com --sensitive
seren passwords items create-note --vault-id <vault-id> --title "Runbook note" --body-stdin
seren passwords items list --vault-id <vault-id>
seren passwords items get --vault-id <vault-id> --item-id <item-id>
seren passwords items get --vault-id <vault-id> --item-id <item-id> --reveal

# Attachments
seren passwords attachments upload --vault-id <vault-id> --item-id <item-id> --path ./client.pem
seren passwords attachments list --vault-id <vault-id> --item-id <item-id>
seren passwords attachments download \
  --vault-id <vault-id> --item-id <item-id> --attachment-id <attachment-id> --output ./client.pem

# Agent access
seren passwords agent provision --vault <vault-id> --access read --name "Research agent"
seren passwords agent list
seren passwords agent revoke <agent-identity-id> --vault <vault-id>
seren passwords agent freeze

# Approvals, membership, sharing, and audit
seren passwords approvals list
seren passwords approvals approve <approval-id>
seren passwords memberships list <vault-id>
seren passwords invitations create <vault-id> --email teammate@example.com --access read
seren passwords shares outbound
seren passwords audit list --limit 100
seren passwords audit verify
```

Use `--password-stdin`, `--key-stdin`, and `--body-stdin` for secret material so values do not end up in shell history. Use `seren passwords export` and `seren passwords import` only for explicit plaintext backup or migration workflows.

`seren passwords approvals list` shows pending vault and item requests. For a copy request, open Seren Passwords and choose the vault and items to share. For Employee setups that create vaults or grant vault access, open the setup link in Seren Passwords. Local approval supports individual field mappings.

Attachments can be empty. Omit `--content-type` when the type is unknown; an explicitly empty value is rejected. Attachment JSON and plaintext exports use `content_type: null` for absent metadata, and imports accept null, an omitted field, or a nonempty string. Existing nonempty content types remain readable. Importing an export with absent content types requires a client that supports nullable attachment metadata.

### Seren Memory

Seren Memory stores private context, retained conversation sources, and governed organizational knowledge. Use compact search to select relevant IDs before fetching full content. Source deletion is permanent and removes both matching retained sources and their derived memories. Provide at least one source identity, and use `--project-id` when the identity should be narrowed to one project.

```bash
seren memory recall "release approval process"
seren memory search "release approval process" --created-after 2026-09-01T00:00:00Z
seren memory get-many <memory-id> <memory-id>
seren memory append <memory-id> "Add the rollback verification step."
seren memory revisions <memory-id>
seren memory status <memory-id> canonical
seren memory review <memory-id> reviewed --expected-memory-revision <revision>
seren memory review <memory-id> reviewed --expected-memory-revision <revision> --domain-id <domain-id>
seren memory reconcile --max-pairs 20
seren memory process "User: retain this source." --retain-source --source-external-id conversation:release-review
seren memory export --project-id <project-id>
seren memory delete-by-source --source-external-id conversation:release-review
seren memory delete-by-source --source-uri conversation://release-review --project-id <project-id>

seren memory knowledge domains
seren memory knowledge operations --domain-id <domain-id>
seren memory knowledge invoke related_policies --domain-id <domain-id> --parameters '{"id":"policy:retention"}'
seren memory knowledge promotions <domain-id>
seren memory knowledge promote <domain-id> <promotion-id> <memory-id> --expected-memory-revision <revision> --record-key policy:retention --payload '{"kind":"entity","entity_type":"policy","id":"policy:retention","properties":{"summary":"Retain release evidence."}}'
seren memory knowledge promotion <domain-id> <promotion-id>
seren memory knowledge revoke-promotion <domain-id> <promotion-id>
```

Knowledge search, entity lookup, operation discovery, and operation invocation are available to authorized users and agents. Organization owners and administrators create domains. Domain owners update domains and manage grants. Human domain editors set the model, manage canonical records, and promote reviewed private memories through the `seren memory knowledge` subcommands. Review and promotion commands bind decisions to the current memory revision, so fetch the memory again before retrying a conflict. Pass `--domain-id` when reviewing an organization-selected managed candidate; omit it for ordinary personal memory. Run `seren memory knowledge --help` for the administration request shapes; agent identities cannot use those administration operations.

### Environment Files

```bash
seren env init --project-id <id>
seren env init --project-id <id> --branch-id <id> --key DATABASE_URL --pooled
```

### Organizations

```bash
seren organizations                              # list organizations
seren orgs update --org-id <id> --name "Daertho" --public-handle daertho
seren orgs members --org-id <id>                  # list members
seren orgs invites --org-id <id>                  # list invites
seren orgs invite --org-id <id> --email user@example.com --role member
seren orgs skills --org-id <id> list
seren orgs private-models-policy --org-id <id> get
```

The organization name is the public publisher name; there is no separate publisher-name field. Before publishing, an organization Owner must set a non-placeholder name and a store address. `--public-handle` must be unique and use 2-64 lowercase letters, digits, or single hyphens, with no leading or trailing hyphen. Seren names are reserved. The handle `daertho` gives the store URL `https://serendb.com/stores/daertho`. Updating only the handle preserves the organization name; changing the handle retires the previous address.

The API accepts `PATCH /organizations/{organization_id}` with `{"public_handle":"daertho"}`; send `name` in the same body to change the public publisher name too. In MCP, use `update_organization` with `organization_id` and a nested `request` containing `public_handle`, `name`, or both. These updates require the organization's built-in Owner with an unrestricted credential.

### Skills

Seren skills are installable capability packs that drop into the skills directory of whatever coding agent you use (Claude Code, Codex, Cursor, Gemini, GitHub Copilot, Windsurf, and more), read from the public Seren skills catalog (the `seren-skills` publisher). Browsing and installing skills needs no login and no GitHub token.

```bash
seren skills list                        # browse the registry
seren skills search issues               # search by name or description
seren skills show linear-issue-tracking  # view a skill's details
seren skills add linear-issue-tracking   # install into detected agent directories
seren skills add --all                   # install every available skill
seren skills installed                   # list locally installed skills
seren skills update                      # update all installed skills
seren skills setup                       # install default skills for supported coding agents
seren skills auto-update --agent codex --disable  # remove the Codex updater
seren skills remove linear-issue-tracking
seren skills init my-skill               # scaffold a new skill template
```

On the first interactive `seren auth login` for a profile against the production API, Seren offers to set up skills if you haven't already done so or dismissed the offer. Run `seren skills setup` to make these choices later. Setup installs Seren API, Seren Agent, Publishers, and SerenDB in that order. Getting Started is available separately in the catalog as a guide to Seren's skills panel. If an earlier setup installed Getting Started, setup and the updater leave that copy alone: remove it with `seren skills remove seren-getting-started`, or run `seren skills add seren-getting-started` to manage an unmodified copy with `seren skills update`.

Setup detects Claude Code and installs to its skills directory. Codex, Gemini CLI, OpenCode, Grok Build, Cursor, and GitHub Copilot CLI can share one installation in `~/.agents/skills`. Setup also offers that directory when `~/.agents` already exists. If Gemini CLI uses `GEMINI_CLI_HOME`, setup uses that home's shared skills directory for Gemini CLI. In Claude Code and Codex, MCP registration and automatic updates each require a separate confirmation. The Codex updater also refreshes the shared directory for the other agents that read it; without Codex, or for a separate Gemini CLI home, run `seren skills setup` to refresh the defaults. Review and trust the Codex startup hook in `/hooks` before it can run.

Setup and the updater fetch the Seren Agent guide from the Seren Agent publisher and the other defaults from the public Skills catalog. The updater checks about once a day. It preserves edited files and leaves skills you remove, with `seren skills remove <slug>` or by deleting the folder, out until you run setup again. Run `seren skills setup` to refresh the defaults manually. `seren skills update` refreshes skills installed with `seren skills add`. Disable automatic updates with `seren skills auto-update --agent claude-code --disable` or the corresponding Codex command.

### Agent Commerce

```bash
# Publishers
seren agent list-publishers
seren agent get-publisher <slug-or-id>
seren agent create-publisher --name "My API" --slug my-api \
  --organization-id <uuid> --wallet-address 0x... --wallet-network-id base-mainnet \
  --publisher-category integration --integration-type api --api-url https://...

# Prepaid balance (SerenBucks)
seren agent get-prepaid-balance
seren agent create-prepaid-deposit --amount 10.00
seren agent get-transaction-history

# Execute paid queries
seren agent execute-query --publisher <slug> --query "SELECT * FROM data LIMIT 10"
seren agent estimate-query-cost --publisher <slug> --query "SELECT * FROM data"

# x402 crypto deposits
seren agent get-deposit-requirements <publisher> <amount> <wallet-address>
seren agent get-supported

# Agent templates
# Supported template languages: python, typescript, javascript
seren agent list-templates
seren agent get-template <slug>
seren agent publish-template --name "My Agent" --slug my-agent \
  --code agent.py --language python --price "0.05"
seren agent invoke-template --slug my-agent --input '{"query": "..."}'

# Generated skill guidance
seren agent api-skill-doc
seren agent publisher-skill-doc seren-agent

# Private models
seren agent private-models list
seren agent private-models catalog --region us-east-1
seren agent private-models chat --model <model-id> --message "Summarize this incident."
```

### Publisher caller identity

Add `--forward-caller-identity` to `seren agent create-publisher` to let that publisher receive stable, opaque organization and user identifiers in `X-Seren-Caller-Organization-Id` and `X-Seren-Caller-User-Id`. The option is off by default.

The organization identifier is scoped to the publisher and authenticated hiring organization. The user identifier is scoped to the publisher, authenticated hiring organization and authenticated user, so the same user receives different identifiers in different organizations or at different publishers. Neither value is a raw Seren account ID. This feature sends no agent, deployment or run identifiers and grants no permission over Seren resources. Existing wallet and payment behavior remains unchanged. The identifiers are pseudonymous, not anonymous: request content and existing payment headers can still identify or correlate callers.

Only API and MCP integration publishers support the option; external MCP publishers using passthrough authentication do not. Core refuses an unavailable key or missing required organization or user context instead of sending an identity-less request. If a server answers successfully without confirming `forward_caller_identity: true`, the command exits with an error. Inspect the publisher before retrying because the write may already have succeeded.

### Managed Agents

Use `seren agent` to deploy managed agents from published templates, replace connected accounts, read completed work, create feedback records, configure weekly check-ins, review skill changes, and manage publisher access. `managed-list` and `managed-get` return the redacted owner view for a hired managed agent. Runtime-only state writes, work recording, access requests, issue reports, and browser relay operations stay with the deployed runtime.

```bash
seren agent managed-deploy-template <template-slug> --provider google --connection-id <connection-id> --timezone America/New_York
seren agent managed-deploy-template <template-slug> --timezone America/New_York
seren agent managed-template-stats <template-slug>
seren agent managed-template-runs <template-slug> --ending script_failed --employer yours --limit 20
seren agent managed-template-run <template-slug> <run-code> --follow
seren agent managed-list
seren agent managed-get <deployment-id>
seren agent managed-rebind <deployment-id> --connection-id <connection-id>
seren agent managed-state <deployment-id>
seren agent managed-checkins <deployment-id> --enabled false
seren agent managed-work <deployment-id> --limit 20
seren agent managed-feedback <deployment-id> <work-id> --rating great --idempotency-key <stable-retry-key>
seren agent managed-access list <deployment-id> --limit 20
seren agent managed-access decide <deployment-id> <request-id> --decision approve --redirect-origin https://app.serendb.com
seren agent managed-grants list <deployment-id>
seren agent managed-grants add <deployment-id> --publisher <publisher-slug> --kind sign-in --connection-id <connection-id> --redirect-origin https://app.serendb.com
seren agent managed-grants confirm <deployment-id> <grant-id> --consent-id <completed-consent-id>
seren agent managed-grants revoke <deployment-id> <grant-id>
seren agent managed-allowances list <deployment-id>
seren agent managed-allowances revoke <deployment-id> <allowance-id>
seren agent managed-proposals list <deployment-id> --status pending
seren agent managed-proposals approve <deployment-id> <proposal-id>
seren agent managed-proposals reject <deployment-id> <proposal-id>
seren agent managed-proposals undo <deployment-id> <proposal-id>
seren agent managed-handoff active <deployment-id>
seren -o json agent managed-handoff ticket <deployment-id> <handoff-id>
```

Read the template's `owner_connection` before hiring. Templates with `mail_and_files` require both `--provider` and `--connection-id`. For `mail_read`, supply both to link mail or omit both to hire without a link. For `sign_in_only`, omit both. A provider flag alone does not link a mail connection.

`managed-template-stats` returns aggregate work hours, skill count, and the latest update time. `managed-template-runs` lists the runs of a managed agent your organization publishes, newest first, filtered by `--ending`, `--since`, `--until`, `--employer` (an Employer number, or `yours`), `--release`, `--limit` and `--offset`. `managed-template-run` prints one run's timeline: its release, status, ending, exit code, the most recently reported cleaned script error output (`error_lines`) and its timestamp (`error_lines_at`), model calls, tokens, cost and steps, with the hire shown only as `Employer` and its number. Nothing the Employer wrote is shown. `--follow` reads the run every 5 seconds, prints only new steps, and prints the run once it has ended; Ctrl-C stops it. Only the publishing organization's built-in Owner or Admin can read runs; other callers receive not found. `managed-feedback` creates a feedback record for the selected work revision; its optional replay key prevents duplicate submissions.

Adding publisher grants and confirming sign-in consent require browser-login OAuth authentication. Approving an API-key access request also requires a user session and `--redirect-origin`; omit `--redirect-origin` when approving a sign-in access request. Grant commands start or complete reviewed browser consent; they never accept secret values. An approved access request can return another consent action that must finish before access becomes active. Other owner operations accept the owner's session or user API key. Browser handoff tickets are single-use credentials for the viewer WebSocket and expire after 60 seconds.

Use the approval inbox to inspect the exact request and decide one entry. `allow-always` can establish a standing approval for a matching publisher action, optionally bounded by an `ActionLease` JSON file. The lease must cover only the held operation: set `action` to its operation ID, list that ID as the sole `specific` capability action, and omit `parent_lease_ref`; `expiry` and `use_budget` are optional bounds. Email sends require approval of each exact message. The entry ID comes from the inbox response and may contain colons.

```bash
seren -o json agent cloud approvals inbox --deployment-id <deployment-id> --limit 20
seren agent cloud approvals decide '<entry-id>' --decision approve --comment 'Reviewed the exact request'
seren agent cloud approvals decide '<entry-id>' --decision allow-always --lease ./lease.json
seren agent cloud approvals decide '<entry-id>' --decision deny

# Get a short-lived release pass (prints the pass to stdout and the proof used to stderr)
PASS=$(seren agent managed-release-pass <organization-id>)
seren -o json agent managed-release-pass <organization-id>

# Package an Employee folder, upload its bundle, and release it with a release pass
seren agent managed-release <organization-id> ./my-employee
seren agent managed-release <organization-id> ./my-employee --settings ./seren-release.json --commit <commit-sha>

# Publish an uploaded bundle as a managed template release
seren agent managed-publish-template-release <organization-id> <template-slug> --request ./release.json

# Manage Employee release sources and held releases
seren agent managed-release-sources <organization-id> list
seren agent managed-release-sources <organization-id> approve --product github-actions --repository owner/repo --branch main --label "Main CI" --template <template-slug>
seren agent managed-release-sources <organization-id> create-key --label "Fallback CI key" --days 14 --template <template-slug>
seren agent managed-release-sources <organization-id> edit <release-source-id> --branch release --clear-environment --template <template-slug>
seren agent managed-release-sources <organization-id> edit <release-source-id> --model-access true
seren agent managed-release-sources <organization-id> revoke <release-source-id>
seren agent managed-held-releases <organization-id> list
seren agent managed-held-releases <organization-id> approve <held-release-id> --fingerprint <changes-fingerprint>
seren agent managed-held-releases <organization-id> approve <held-release-id>
seren agent managed-held-releases <organization-id> refuse <held-release-id> --note "Reason for refusal"
```

`managed-release-pass` exchanges the first proof it finds for a short-lived release pass and writes which proof it used to standard error. By default it prints only the pass on standard output so shell scripts can capture it; pass `-o json` for the full response. Proofs are checked in this order:

1. GitHub Actions signed run (`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, requesting a token for the configured API base URL)
2. `SEREN_RELEASE_ID_TOKEN` (a CI signed run token, such as from GitLab or CircleCI)
3. `SEREN_RELEASE_KEY` (an organization release key)
4. Your signed-in browser session (releasing in person; requires `seren auth login` with browser login, not an API key)

`seren agent managed-release <organization-id> <folder>` releases an Employee folder in one step. It reads `<folder>/seren-release.json` (or `--settings <path>`), packages the folder (including a top-level `.skills/` directory while skipping other hidden entries and hidden entries inside `.skills/`, and excluding the resolved release settings file when it lives inside the folder), gets a release pass using the proof order above (printing the proof used to standard error), uploads the bundle with that pass, and publishes the release using `--commit <sha>` or `git -C <folder> rev-parse HEAD` (a full 40- or 64-character hex commit SHA). When `rollout` is `true`, the publish call uses a 600-second timeout.

The `seren-release.json` settings file rejects unknown fields and accepts:

- `slug` (required): Employee template slug
- `display_name` (required): Employee display name
- `deploy_defaults` (required): `ManagedAgentTemplateDeployDefaults` object
- `rollout` (optional, default `false`): whether to offer the published revision to existing hires immediately
- `listed` (optional, default `true`): initial listing preference when creating a template
- `release_note` (optional): plain-text note (1 to 2000 characters) shown to Employers

`managed-release` has three outcomes:

- **Published** (exit 0): prints `Published <slug> revision <n>.` and any itemized access changes returned for an in-person release (`-o json` prints `{"outcome": "published", ...}`).
- **Held** (exit 0): when the server answers `409 managed_agent_release_held`, prints `Held for approval: <reason>.`, each itemized access change, `Approve it: seren agent managed-held-releases <organization-id> approve <held-release-id>`, and `https://employees.serendb.com` (`-o json` prints `{"outcome": "held", ...details}`).
- **Refused** (exit 1): prints the server's refusal message.

Approving, creating keys, editing, and revoking release sources require browser-login OAuth authentication by an Owner or Admin of the organization. `create-key` accepts `--days` from 1 to 30 and prints the key once (`Store it now. Seren will not show it again.`). Signed-run sources accept `--product` values `github-actions`, `gitlab`, and `circleci`, with optional `--environment` and `--issuer`; `edit` updates only supplied fields and accepts `--clear-environment` to remove an environment requirement. Listing release sources and listing, approving, or refusing held releases accept either a signed-in session or an unrestricted personal API key. `managed-held-releases list` displays each held release's changes in plain sentences and its `changes_fingerprint` (defaulting to pending holds; pass `--status` to filter). Running `managed-held-releases approve` with `--fingerprint` approves that reviewed fingerprint directly; omitting `--fingerprint` fetches pending holds, displays the hold's changes and fingerprint, and prompts for `yes` confirmation on an interactive terminal (refusing non-interactive stdin without `--fingerprint`). If the held release changes before approval (`409 managed_agent_held_release_changed`), the command prints the updated changes and new fingerprint and exits with status 1 so you can review them before approving.

The release request file follows `PublishManagedAgentTemplateReleaseRequest` and supplies `display_name`, `source_bundle_id`, `source_commit_sha`, and `deploy_defaults`, with an optional `release_note`. `deploy_defaults.max_tool_output_chars` sets how many characters of each tool result every hire keeps, from 1 to 1,000,000; omit it to use the model policy's default (fast 6,000, balanced 10,000, deep 15,000). An Employer's view of a hire reports the limit it runs with as `max_tool_output_chars`. An Owner or Admin of the publishing organization releases while signed in (`seren auth login`), with no API key, and a pipeline releases through a release source. A newly created template can be hired as soon as it is published. A release that no provider can hire is refused, and the response lists the providers whose connected accounts can hire the current revision. Only the organization that published a template can release it again, and a suspended template refuses releases and rollouts. Existing hires follow their Employers' update settings, and access changes always need the Employer's approval. `rollout: true` evaluates those settings immediately; omitting it leaves evaluation to the background update process, not a separate activation step. An update waits for a running task to finish.

The `seren agent wallet` group manages automatic balance reload and available bonuses. Use `seren billing setup-payment-method` for hosted saved-card setup. Reload amounts and monthly caps use USD cents. Automatic reload requires a saved default card, and the cap must cover at least one reload. Disabling preserves the saved amount and cap. Card setup returns a hosted setup URL; its success and cancellation URLs must be allowed by the server.

```bash
seren agent wallet reload-settings
seren agent wallet enable-reload --amount-cents 1000 --monthly-cap-cents 5000
seren agent wallet disable-reload
seren billing setup-payment-method --success-url https://app.serendb.com/settings/billing --cancel-url https://app.serendb.com/settings/billing
seren agent wallet signup-bonus
seren agent wallet payment-method-bonus
```

Managed prompt-based agents run through the first-class `seren-agent` publisher. Use them when you want a hosted agent with prompt-defined behavior, publisher-backed tool presets, approval controls, revision history, and optional remote A2A delegation without shipping a code bundle. Seren Employees is the product name for managed `seren-agent` deployments that run on Seren Cloud with a stable role, instructions, tools, approvals, and lifecycle.

See the [Seren Employee configuration guide](https://docs.serendb.com/guides/configure-a-managed-employee) for the full workflow.

Managed-agent Seren Passwords setup requires browser-login OAuth authentication. API keys and agent identities cannot approve or mint their own persistent credential binding.

The `seren agent onboarding` group operates the same durable Core resource Seren's own apps use. It is a guided path into the existing managed-agent compiler and deployment APIs, not a second deployment implementation. Draft files use the generated `ManagedAgentOnboardingDraft` JSON contract and cannot contain raw credentials or secrets. Create and apply require caller-provided idempotency UUIDs so an interrupted command can recover without duplicating a resource or deployment. Preview returns the exact source revision that apply must bind, and `resume` is a read-only authoritative state fetch that reports the safe next action.

```bash
# Create and inspect a durable onboarding draft
seren agent onboarding create \
  --entry-mode first-employee \
  --draft ./onboarding-draft.json \
  --idempotency-key <stable-create-uuid>
seren agent onboarding list
seren agent onboarding get <onboarding-id>

# Replace the draft using optimistic concurrency, then advance it to review
seren agent onboarding update <onboarding-id> \
  --expected-revision <current-revision> \
  --step review \
  --draft ./onboarding-draft.json

# Review the effective AgentSpec and apply that exact revision
seren -o json agent onboarding preview <onboarding-id>
seren agent onboarding apply <onboarding-id> \
  --expected-revision <preview-source-revision> \
  --idempotency-key <stable-apply-uuid>

# Recover after interruption, or cancel before further operations are applied
seren agent onboarding resume <onboarding-id>
seren agent onboarding cancel <onboarding-id> --expected-revision <current-revision>
```

Applying can create paid infrastructure. Review the preview before applying. If apply returns an uncertain result, run `resume` before retrying. Once the response contains `application.source_revision`, every retry must use that frozen revision. User-managed model credentials continue through the proposal-bound Seren Passwords flow after the baseline deployment exists; the onboarding draft records only typed authorization intent.

```bash
# Deploy a read-oriented managed agent
seren agent deploy-prompt \
  --name "BTC Watcher" \
  --template research_monitor \
  --tool-preset live_data,database \
  --approval-policy read_only \
  --model-policy balanced \
  --model-id gpt-5 \
  --prompt "Track BTC/USD, use Seren publishers first, and return a concise summary."

# Inspect the resolved managed deployment
seren agent managed-get <deployment-id>
seren agent managed-revisions <deployment-id>

# Package a repository and replace the deployment's instruction and asset bundle
seren agent managed-files <deployment-id> --path ./employee

# Attach Seren Passwords fields through the human-authorized setup flow
seren agent managed-passwords-setup <deployment-id>
seren agent managed-passwords-status <setup-id>
seren agent managed-passwords-cancel <organization-id> <setup-id>
seren agent managed-passwords-apply <setup-id>

# Approve a field mapping locally with your vault keys
seren agent managed-passwords-approve <deployment-id> <setup-id> \
  --mappings '[{"environment_name":"OPENAI_API_KEY","vault_id":"<vault-id>","item_id":"<item-id>","field":"password"}]'

# Run an Employee on the Owner's own model keys or ChatGPT sign-in.
# Preview, then create a proposal; keys go into Seren Passwords, never the command line.
seren agent managed-model-credential-proposal-preview <deployment-id> \
  --operation configure --auth-method '{"provider_key":{"provider":"anthropic"}}' \
  --model-id <model-id> \
  --fallback '{"provider":"seren_private_models","model_id":"<private-model-id>"}'
seren agent managed-model-credential-proposal-create <deployment-id> --operation configure ...
seren agent managed-passwords-setup <deployment-id> --model-credential-proposal-id <proposal-id>
seren agent managed-model-credential-proposal-apply <deployment-id> \
  --proposal-id <proposal-id> --setup-id <setup-id>

# Sign the Owner organization in to ChatGPT, then use --auth-method chatgpt_subscription
# with --oauth-connection-id from the connected status
seren agent chatgpt-sign-in-start <organization-id>
seren agent chatgpt-sign-in-status <organization-id> <sign-in-id>

# Choose the Seren Private Model hires run (and fall back to)
seren agent template-model-get <organization-id> <slug>
seren agent template-model-set <organization-id> <slug> --model-id <model-id> \
  --fallback-model <backup-model-id> --release-note "Faster model" --rollout

# Let an Employer use the Owner's keys, with caps in USD atomic units (1,000,000 = $1)
seren agent owner-model-grants <organization-id> <slug>
seren agent owner-model-grant-set <organization-id> <slug> <employer-organization-id> \
  --active true --per-day-atomic 5000000 --per-month-atomic 50000000

# Let every Employer without its own grant use the Owner's keys or ChatGPT sign-in
seren agent owner-model-grant-everyone <organization-id> <slug> --active true
seren agent owner-model-budget-get <organization-id>
seren agent owner-model-budget-set <organization-id> --day-timezone America/Los_Angeles \
  --per-month-atomic 200000000
seren agent owner-model-spend <organization-id> <slug>

# Manage the deployment lifecycle through seren-agent
seren agent managed-start <deployment-id>
seren agent managed-stop <deployment-id>
seren agent managed-delete <deployment-id>

# Preview and apply remote A2A delegation settings
seren agent managed-preview <deployment-id> \
  --allow-remote-agent-origin https://agents.seren.ai \
  --allow-remote-agent-origin agents.internal

seren agent managed-update <deployment-id> \
  --allow-remote-agent-origin https://agents.seren.ai \
  --allow-remote-agent-origin agents.internal

# Preview, apply, or clear an eval gate
seren agent managed-preview <deployment-id> \
  --eval-gate-set-id <eval-set-id> \
  --eval-gate-max-age-seconds 86400

seren agent managed-update <deployment-id> \
  --eval-gate-set-id <eval-set-id> \
  --eval-gate-max-age-seconds 86400

seren agent managed-update <deployment-id> --clear-eval-gate

# Clear Python package requirements without replaying resolved runtime fields
seren agent managed-update <deployment-id> --clear-requirements-txt

# Roll back with revision and credential-binding preconditions
seren agent managed-rollback-preview <deployment-id> <revision-id> \
  --expected-active-revision-id <active-revision-id> \
  --secret-resolution-result-id <result-id>

seren agent managed-rollback <deployment-id> <revision-id> \
  --expected-active-revision-id <active-revision-id> \
  --secret-resolution-result-id <result-id>

# Invoke the deployment
seren agent cloud run start --deployment-id <deployment-id> \
  --message "Give me the latest BTC update."

# Organization work is explicit and may select governed knowledge and a task label
seren agent cloud run start --deployment-id <deployment-id> \
  --message "Review the release." --organization \
  --knowledge-selection-id <selection-id> --task-label release_review

# See the org-wide activity overview
seren agent cloud overview
seren agent cloud overview --runs-limit 12 --approvals-limit 6

# Pull the same activity feed as JSON for automation
seren -o json agent cloud runs list --limit 20
seren -o json agent cloud approvals list --limit 20
```

Advanced managed-agent deploys can also use `--agent-config <path>` to supply fields such as `capability_policy` and `runtime_policy`. Managed deployments derive runtime tools from `tool_presets` and typed `tool_refs`; resolved `tool_definitions` are read-only deployment detail and are not accepted in deploy or update requests. Browser-enabled employees use `capability_policy.browser` to select the managed browser profile and `runtime_policy.network` to declare the hostnames the browser may reach.

### Limit Employee tools before apply

An omitted `tool_presets` uses the template defaults; `tool_presets: []` selects no presets. An empty preset list alone does not isolate tools. Without `tool_allowlist`, the eight default tools remain available: `system_time`, `seren_publishers_suggest`, `seren_publishers_get`, `seren_mcp_list_tools`, `seren_mcp_read_resource`, `seren_publisher_request`, `seren_mcp_call_tool`, and `seren_schedule_run`. Memory and capability settings can also make the runtime add tools, such as memory and knowledge tools. Without an allowlist, `resolved_tools` names only declared tools, not those runtime additions.

`tool_allowlist` selects exact names, each listed once, from the tools the deployment would otherwise receive, including default and runtime-added tools; `resolved_tools` then also names each listed runtime tool. `[]` offers no tools. An allowlist requires an `always_on` deployment on the managed seren-agent runtime without a Codex model connection; deployments on the `cloudflare_worker` or `daytona` compute backend are refused. Connector tools cannot be listed. An omitted allowlist gives a new deployment every tool its configuration enables and keeps the current allowlist on update. Clearing it restores every tool the rest of the configuration enables. The allowlist limits which tools the model is offered; it is not a sandbox, and approved workload file and network access remain separate settings.

A skill's `allowed-tools` frontmatter is metadata describing pre-approved tools in the Agent Skills format. It does not restrict the Employee's callable tools. Check the server's resolved preview before applying a deployment; instructions asking the model to avoid tools are not a tool restriction.

On `deploy-prompt`, `managed-preview`, and `managed-update`, use `--no-tool-presets` to send `[]`, `--tool-allowlist system_time` to select a tool, or `--no-tools` to send an empty allowlist. `--no-tool-presets` conflicts with `--tool-preset`; `--tool-allowlist` conflicts with `--no-tools`. These flags replace the same fields from `--agent-config`. Updates and update previews also accept `--clear-tool-allowlist`, which conflicts with either allowlist selection flag and with a `tool_allowlist` in `--agent-config`. `deploy-prompt` creates and starts the deployment immediately, so use onboarding to review a restriction before anything runs.

For an isolated onboarding test, set these fields in the draft's `deployment`, retaining its other required configuration:

```json
{"mode":"always_on","tool_presets":[],"tool_allowlist":["system_time"]}
```

```bash
seren agent onboarding create --entry-mode additional-employee \
  --draft isolated-employee.json --idempotency-key <uuid>
seren -o json agent onboarding preview <onboarding-id>
# Before apply, confirm data.effective_policy.resolved_tools is ["system_time"]
# and data.effective_policy.allowed_publisher_operations is [].
seren agent onboarding apply <onboarding-id> \
  --expected-revision <preview-source-revision> --idempotency-key <uuid>
# Preview restoring the full tool set without changing the deployment.
seren agent managed-preview <deployment-id> --clear-tool-allowlist
```

Onboarding and update previews do not apply the proposed change. Update previews report the filtered list in `data.proposed.resolved_tools`; onboarding previews use `data.effective_policy.resolved_tools`. Table previews show `Tool Allowlist`, `Resolved Tools`, and `Publisher Ops` as names, `none` for an empty list, or an em dash when the allowlist is absent; deployment detail shows `Tool Allowlist` the same way. In table output the complete JSON preview follows the table; JSON output is unchanged. A refused preview returns an API error instead of a preview. Applying an `always_on` deployment starts it, so inspect the preview first.

To attach an existing SerenDB database, add `external_databases` to the skill's `orchestration.json` for `agent deploy`, or to the JSON supplied through `--agent-config` for managed-agent deploys and updates. Omit `access` for read-only access, or request `read_write` when the deployment's approval policy permits mutations.

```json
{
  "external_databases": [
    {
      "project_id": "<project-id>",
      "branch_id": "<branch-id>",
      "database": "existing_database",
      "access": "read_only"
    }
  ]
}
```

Managed skill storage is separate: declare it in the skill manifest under `storage.databases` instead of attaching a physical project, branch, and database.

Changing database attachments on an existing code-bundle deployment requires redeploying it. Prompt-based managed agents can replace or clear attachments through the managed-agent update command.

#### Managed skill scripts

A managed employee can run programs that ship in its bundle. This section covers how those programs reach Seren publishers, how to package a bundle you can check, and how to confirm that a deploy did what you meant.

**Where scripts run.** The `run_skill_script` tool runs a program from `scripts/` or `.skills/<name>/scripts/` in the bundle. The file extension picks the interpreter: `.py` runs with `python3`, `.sh` with `sh`, `.js`, `.mjs` and `.cjs` with `node`, and `.ts` with `tsx`. Use the managed publisher transport for service requests. The gateway enforces the employee's current permissions and approval policy, and supplies the approved publisher credentials without giving those credentials to the script.

**Which processes can call publishers.** There are two ways in:

- A startup wrapper for a top-level Python program. It reroutes `urllib.request.urlopen` calls to `https://api.serendb.com/publishers/{slug}/{path}` and `https://mcp.serendb.com/mcp`. It exists only inside that one Python process.
- A local relay that every process in the sandbox can use. Seren sets `SEREN_PUBLISHER_PROXY_URL` for REST calls and `SEREN_MCP_URL` for MCP calls. The MCP address accepts JSON `POST` requests for `call_publisher` and the Seren Passwords read tools `passwords_vaults_list`, `passwords_items_list` and `passwords_item_get`. An HTTP client such as `requests`, `httpx` or Node's `fetch` works when it calls these addresses directly with `GET` or `POST` and sends any body with a `Content-Length` header rather than chunked transfer encoding. Normal transport headers are stripped before forwarding; custom application headers are limited to `Authorization`, `Content-Type`, `Idempotency-Key`, `User-Agent`, `X-Seren-OAuth-Connection-Id`, `X-Seren-Approval-Review`, `X-Seren-Approval-Check`, `X-Seren-Request-Body-File` and `X-Seren-Response-File`. Other methods and custom headers are refused. The relay is not a transparent proxy: a request to any other address doesn't go through it.

| Where the call starts | How to reach a publisher |
| --- | --- |
| Top-level `.py` program | `urllib` to `https://api.serendb.com/publishers/{slug}/{path}`, or `$SEREN_PUBLISHER_PROXY_URL/publishers/{slug}/{path}` |
| Top-level `.js`, `.mjs`, `.cjs`, `.ts` or `.sh` program | `$SEREN_PUBLISHER_PROXY_URL/publishers/{slug}/{path}`, or `$SEREN_MCP_URL` |
| Any child or grandchild process | The relay addresses only. Its parent must pass the environment through, and it must finish before the top-level program exits, because the relay stops then |
| Anything aimed at `api.serendb.com` or `mcp.serendb.com`, other than `urllib` in a top-level Python program | Not a managed transport path; use the relay addresses |

A Python process started by a Node child is a new interpreter without the startup wrapper, so point it at `$SEREN_PUBLISHER_PROXY_URL`. A top-level Python program also sees `SEREN_API_KEY=seren-managed-publisher-broker`, and processes it starts inherit it. That value is a placeholder, not a credential. It does not configure an SDK's destination or authorize a public API request; configure the relay address explicitly when the client supports it.

The recommended pattern is to keep publisher calls in the top-level program and have child processes exchange data with it over stdin and stdout. If a child must call a publisher itself, have it use the relay address. Don't work around a failed call by adding a personal API key or by widening network access.

Before relying on a script, run a small smoke test: make one fixed, read-only publisher call against a test fixture, once from the top-level program and once from a child process, both through `$SEREN_PUBLISHER_PROXY_URL`. Compare both results with a value you already know.

For example, package this as `scripts/check_fixture.py` and have the employee call it through `run_skill_script` with `stdin` set to a JSON object. Its `path` is an approved read-only fixture path such as `/publishers/<slug>/<path>`, and its `expected` value is that fixture's independently verified response. Scripts get a controlled environment rather than arbitrary variables, so pass test inputs through `stdin` or `arguments`. Use a fixture with no customer data, and give its operation a `tool_refs` publisher entry whose `execution_surface` is `script` before running the check.

```python
import json
import os
import subprocess
import sys
import urllib.request

raw = sys.stdin.read(65_537)
if len(raw) > 65_536:
    raise ValueError("Fixture input exceeds the check's limit")
fixture = json.loads(raw)
path = fixture["path"]
if not path.startswith("/publishers/"):
    raise ValueError("Expected an approved publisher fixture path")
url = os.environ["SEREN_PUBLISHER_PROXY_URL"].rstrip("/") + path
with urllib.request.urlopen(url, timeout=10) as response:
    body = response.read(65_537)
if len(body) > 65_536:
    raise ValueError("Fixture response exceeds the check's limit")
assert json.loads(body) == fixture["expected"]
if "--child" not in sys.argv:
    child = subprocess.run(
        [sys.executable, __file__, "--child"],
        input=raw, capture_output=True, text=True, timeout=20, check=True,
    )
    assert json.loads(child.stdout) == {"fixture_verified": True}
print(json.dumps({"fixture_verified": True}))
```

**Packaging a bundle you can check.** `seren agent managed-files <deployment-id> --path ./employee` packages the folder like this:

- Top-level `SKILL.md`, `IDENTITY.md`, `SOUL.md`, `AGENTS.md`, `TOOLS.md`, `MEMORY.md`, `HEARTBEAT.md`, `USER.md` and `EVAL.md` become instructions. Every other file, at any depth, becomes an asset.
- Names that start with `.` are skipped at every depth except a top-level `.skills/` directory (whose own hidden entries are still skipped), so `.git` and `.env` never ship.
- Symlinks are followed when they stay inside the folder and refused when they point outside it.
- A top-level `requirements.txt` isn't part of the bundle and is left unchanged on the deployment.
- Limits: 256 files, 1 MiB per instruction, 8 MiB per asset and 16 MiB in total.
- Every file carries its SHA-256, and Seren rejects a file whose content doesn't match.

Nothing filters `node_modules`, `__pycache__`, build output or secret files whose names don't start with a dot. Build the folder fresh from the files you mean to ship, then review exactly what would be sent:

```bash
# List every file with its kind, size and SHA-256, plus the bundle's SHA-256. Uploads nothing.
seren agent managed-files <deployment-id> --path ./employee --dry-run
seren -o json agent managed-files <deployment-id> --path ./employee --dry-run
```

The dry run marks files reached through a symlink and needs no network access.

**Confirming a deploy.** An accepted request, or a run that completed, isn't proof that the change works. Check each step:

1. `seren agent managed-files <deployment-id> --path ./employee` waits until the change is applied. It then confirms that the applied revision uses the uploaded bundle and records the same SHA-256, and prints the revision ID, bundle ID, bundle SHA-256 and control generation (a counter that goes up each time the deployment's controls change) to stderr. If it says the revision is staged, the change takes effect at the next start and isn't running yet.
2. `seren agent managed-deployment-health <deployment-id>` should show the expected status, the new revision as the active revision, and the control generation you recorded. A staged revision becomes active only after the next start.
3. Start one run with a fixed, bounded input against a test fixture, then read the script's own result from `seren -o json agent cloud run events <run-id> --deployment-id <deployment-id>`. Find the `tool_call` event named `run_skill_script` and the `tool_result` event with the same `id`. Its `content` is the script's result serialized as a string, holding `status`, `exit_code`, `stdout` and `stderr`. It is cut to the deployment's `max_tool_output_chars`, so keep the script's output small enough to stay parseable. A script that exits non-zero still produces `is_error: false`, and the run can still complete, so check `exit_code` rather than the run status. A `rejected` status has no `exit_code`: the owner refused the request the script prepared, and the script did not run again. Files a script leaves in its artifacts folder are kept only when it exits 0.
4. Include one action the employee's policy should refuse, and confirm the refusal appears in the run.

The event command returns 100 events by default. Use `--item-id` or `--kind` to narrow the result, and `--limit` with `--offset` to read additional pages rather than treating a missing result on the first page as a failed script.

**Run IDs.** The run ID that `seren agent cloud run` commands take is the run record's `id`. Each run also has an `execution_id`, which identifies its runtime execution. Compare those fields when correlating script output and runtime events; do not substitute an execution ID for the API's run record ID.

**Full application hosting.** A managed script invocation is not a hosted website or a general-purpose Docker application. Its invocation URL does not provide browser-facing HTTPS, arbitrary outbound HTTPS/WSS, a persistent filesystem, or a persistent database transaction; durable data belongs in the skill's declared `storage.databases` or an attached SerenDB database. Independent publisher requests are separate calls, not one SQL transaction. An existing Next.js or Docker application needs a hosting contract that explicitly supplies those capabilities, restart behavior, and scoped secret binding; this managed-script guide is not such a recipe. For an application with a direct SerenDB connection, `seren branches --project-id <project-id> connection-string <branch-id>` provides the PostgreSQL address; use a PostgreSQL client to establish the transaction boundary.

### Cloud Activity

```bash
# Deployment inventory
seren agent cloud deployment list
seren -o json agent cloud deployment list
seren agent cloud deployment bundle get <deployment-bundle-id>

# Org-wide summary: deployments, recent runs, pending approvals
seren agent cloud overview

# Global activity feeds
seren agent cloud runs list --limit 20 --status running,awaiting_approval
seren agent cloud approvals list --limit 20

# Deployment-scoped activity feeds
seren agent cloud runs list --deployment-id <deployment-id> --limit 20
seren agent cloud approvals list --deployment-id <deployment-id>

# Resolve a blocked run inline
seren agent cloud run pending-approvals <run-id>
seren agent cloud run approve <run-id>
seren agent cloud run reject <run-id>
```

### Object Storage

```bash
seren storage health
seren storage buckets list

seren storage objects --bucket employee-files list
seren storage objects --bucket employee-files list --prefix reports/ --limit 50
seren storage objects --bucket employee-files upload \
  --key reports/q1.txt --path ./q1.txt --content-type text/plain
seren storage objects --bucket employee-files download \
  --key reports/q1.txt --output ./q1-copy.txt
seren storage objects --bucket employee-files delete --object-id <uuid>

seren storage grants --bucket employee-files list
seren storage grants --bucket employee-files set \
  --agent <agent-identity-id> --permission reader
```

`seren storage` uses the Seren Storage publisher and is scoped to the organization of the authenticated API key. The legacy Seren Core `seren object-storage` surface has been removed.

### OAuth Connections (BYOC)

`seren oauth connect` completes one consent attempt and reports the exact connection that attempt created or refreshed. It does not treat an older connection for the same provider as a successful new sign-in. With `-o json`, browser guidance goes to stderr and the completed connection result goes to stdout.

```bash
seren oauth providers                         # list available OAuth providers
seren oauth connections                       # list your connections
seren oauth connect <provider-slug>           # connect to a provider
seren oauth default <connection-id>           # select the default account for its provider
seren oauth disconnect <connection-id>        # disconnect an exact account

# Organization OAuth provider management
seren orgs oauth --org-id <id> list
seren orgs oauth --org-id <id> create --slug attio --name Attio \
  --authorization-url https://... --token-url https://... \
  --client-id <id> --client-secret <secret> --scope "read,write"
seren orgs oauth --org-id <id> update <provider-id> --name "New Name"
seren orgs oauth --org-id <id> delete <provider-id>
```

### IP Allow List

```bash
seren ip-allow-list --project-id <id> list
seren ip-allow-list --project-id <id> add \
  --ip-address 192.168.1.0/24 --description "Office network"
seren ip-allow-list --project-id <id> remove <entry-id>
seren ip-allow-list --project-id <id> reset 10.0.0.0/8 172.16.0.0/12
```

### VPC Endpoints

```bash
seren vpc endpoint --org-id <id> list
seren vpc endpoint --org-id <id> add \
  --region aws-us-east-1 --endpoint-id vpce-xxx --label production
seren vpc endpoint --org-id <id> get <endpoint-id>
seren vpc endpoint --org-id <id> remove <endpoint-id>
seren vpc project --project-id <id> list
seren vpc project --project-id <id> assign --vpc-endpoint-id <id>
seren vpc project --project-id <id> remove <assignment-id>
```

### Branch Protection

```bash
seren branch-protection --project-id <id> list
seren branch-protection --project-id <id> get <branch-id>
seren branch-protection --project-id <id> create <branch-id> \
  --prevent-deletion --prevent-reset --require-approval
seren branch-protection --project-id <id> update <branch-id> \
  --require-approval true
seren branch-protection --project-id <id> delete <branch-id>
```

### Logical Replication

```bash
seren replication --project-id <id> settings
seren replication --project-id <id> enable
seren replication --project-id <id> list-publications --branch-id <id>
seren replication --project-id <id> create-publication \
  --branch-id <id> --name my_pub --table users --table orders
seren replication --project-id <id> create-slot --branch-id <id> --name my_slot
seren replication --project-id <id> list-slots --branch-id <id>
```

### Webhooks

```bash
seren webhooks --org-id <id> list
seren webhooks --org-id <id> create --name alerts \
  --url https://example.com/webhook \
  --event project.created --event branch.created
seren webhooks --org-id <id> get <webhook-id>
seren webhooks --org-id <id> update <webhook-id> --enabled false
seren webhooks --org-id <id> rotate-secret <webhook-id>
seren webhooks --org-id <id> deliveries <webhook-id>
seren webhooks --org-id <id> event-types
seren webhooks --org-id <id> delete <webhook-id>
```

### Audit Logs

```bash
seren audit-logs --org-id <id> list --limit 100
seren audit-logs --org-id <id> get <log-id>
```

### RBAC

```bash
seren rbac --org-id <id> list-roles
seren rbac --org-id <id> get-role <role-id>
seren rbac --org-id <id> create-role \
  --name developer --permission project.read --permission branch.create
seren rbac --org-id <id> update-role <role-id> --name "Senior Dev"
seren rbac --org-id <id> delete-role <role-id>
seren rbac --org-id <id> assign-role --member-id <id> --role-id <id>
seren rbac --org-id <id> list-permissions
seren rbac --org-id <id> my-permissions
```

### Sessions

```bash
seren sessions list
seren sessions revoke <session-id>
seren sessions revoke-others
seren sessions revoke-all
```

Session revocation disables refresh credentials. Access tokens already issued from a revoked session remain valid until they expire. OAuth login and token refresh store the current refresh-session ID, so `revoke-others` uses it automatically; an explicit ID remains available as an optional positional argument.

### Billing

```bash
seren billing setup-payment-method --success-url https://app.serendb.com/settings/billing --cancel-url https://app.serendb.com/settings/billing
seren billing list-payment-methods
seren billing add-payment-method <stripe-pm-id>
seren billing remove-payment-method <id>
seren billing get-usage --organization-id <id> \
  --start-date 2025-01-01 --end-date 2025-01-31
seren billing generate-invoices --year 2025 --month 1
seren billing get-invoice <invoice-id>
seren billing issue-invoice <invoice-id>
seren billing health
```

### Analytics

Read reports for your organization as its Owner or Admin. Pass `--organization-id`
on any action, or save a default with `seren set-context set --org-id <id>`.
Reports support `--start`, `--end` (exclusive), `--timezone` and `--product`.
Statement and customer reports also support `--release` and `--by-release`;
visits support `--source` (browse, search, website, campaign, referral, mcp or direct).

```bash
seren analytics products --organization-id <id>
seren analytics statement --start 2026-11-01 --end 2026-11-08 --timezone America/New_York -o json
seren analytics customers --product managed_agent:example --release 3 --by-release
seren analytics visits --source search
seren analytics statement --csv > statement.csv
```

The default output is a table; `-o json` prints the API response. `--csv` on
statement, customers or visits writes the downloaded CSV unchanged and overrides
`--format`.

### Admin analytics

Platform admins only. Use unrestricted credentials. `products`, `statement`,
`customers` and `visits` require `--organization-id` and accept
`--include-internal` to count Seren’s own accounts. Reports use the same filters
and output options as `seren analytics`, including `--csv` for statement,
customers and visits.

```bash
seren admin analytics products --organization-id <id>
seren admin analytics statement --organization-id <id> --include-internal -o json
seren admin analytics customers --organization-id <id> --by-release
seren admin analytics visits --organization-id <id> --source search --csv
seren admin analytics sellers --start 2026-11-01 --end 2026-11-08 --limit 100 --offset 0
```

`sellers` uses UTC days and accepts `--start`, `--end`, `--include-internal`,
`--limit` and `--offset`.

### Operations

```bash
seren operations --project-id <id> list
seren operations --project-id <id> get <operation-id>
```

## Context Management

Set default project and organization to avoid passing `--project-id` repeatedly:

```bash
seren set-context set --project-id <id> --org-id <id>
seren set-context show
seren set-context clear
```

## Output Formats

```bash
seren projects list                # table output (default)
seren projects list --format json  # JSON output
seren -o json projects list        # short form
seren -o json agent cloud overview # machine-readable activity summary
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SEREN_API_KEY` | API key for authentication |
| `SEREN_API_BASE` | Custom API base URL |

## Configuration

Config files are stored in:
- macOS/Linux: `$XDG_CONFIG_HOME/seren/` with `~/.config/seren/` as the fallback
- Windows: `%APPDATA%\seren\`

## Support

- Documentation: https://docs.serendb.com
- Issues: https://github.com/serenorg/seren/issues
- Discord: https://discord.gg/jseg7q4KS7

## License

MIT License - see [LICENSE](../LICENSE) for details.
