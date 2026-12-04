<p align="center">
  <img src="docs/assets/logo.svg" width="112" alt="Unspoken logo: a shushing face, finger in front of the lips">
</p>

<h1 align="center">Unspoken</h1>

<p align="center">
  <b>Your AI agents get access, not secrets.</b><br>
  A local vault, MCP server and credential broker that lets agents <i>use</i> secrets without ever <i>seeing</i> them.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-8b5cf6?style=flat-square"></a>
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10-512bd4?style=flat-square&logo=dotnet&logoColor=white">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-22d3ee?style=flat-square">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-server%20%2B%20gateway-0b0b14?style=flat-square">
  <img alt="Version" src="https://img.shields.io/badge/version-0.17.0%20preview-f59e0b?style=flat-square">
  <img alt="Dependencies" src="https://img.shields.io/badge/third--party%20packages-0-10b981?style=flat-square">
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-for-agents-mcp-first-shell-as-fallback">For agents</a> ·
  <a href="#-mcp-gateway-unspoken-in-front-of-your-other-mcp-servers">MCP gateway</a> ·
  <a href="#-how-it-protects-secrets">Security model</a> ·
  <a href="#-unspoken-hub-teams-with-single-sign-on-approvals-and-audit">Hub</a> ·
  <a href="docs/THREAT-MODEL.md">Threat model</a>
</p>

---

AI agents (Copilot, Claude, Codex, Cursor, Gemini, local LLMs...) see everything that passes through their tools. Command
output becomes part of the chat, gets sent to the model provider, and lands in logs and history. "Read the key from
`.env`" or "print the token" leaks it.

Unspoken is a small, single-file .NET 10 CLI and MCP server for Windows, macOS and Linux. The agent asks for a secret **by
name**. Unspoken injects the value straight into the one process that needs it, and masks the value in everything that
process prints. The agent gets the work done. The value never enters the conversation.

```mermaid
sequenceDiagram
    autonumber
    participant A as 🤖 AI agent
    participant U as 🔐 Unspoken
    participant P as ⚙️ python app.py
    A->>U: unspoken_run(command "python", env OPENAI_API_KEY = "openai")
    Note over U: policy check, approval if the secret is sensitive
    U->>P: start it with the value in its environment (memory only)
    P-->>U: stdout and stderr
    Note over U: redactor masks every vault value, in every encoding
    U-->>A: "...[unspoken:openai]..."
```

## ✨ Highlights

| | |
|---|---|
| 🔑 **Secrets by name** | Agents ask for `openai`, never see `sk-...`. Output is masked raw, Base64, hex, URL- and JSON-encoded. |
| 🌐 **HTTP broker** | Unspoken sends the API request itself, only to hosts the secret is bound to. Nothing the agent runs ever holds the value. |
| 🧩 **MCP gateway** | Sits in front of your other MCP servers: tokens leave `mcp.json`, every tool call gets policy, approvals, masking and audit. |
| 👆 **Human proof** | Approving, revealing or loosening anything needs your master password or a physical security key. Agents can do neither. |
| ⏱️ **Short-lived credentials** | Postgres, SQL Server, Entra, AWS STS and HashiCorp Vault logins minted per use, revoked right after. |
| 🏢 **Your existing vaults** | Azure Key Vault, HashiCorp Vault / OpenBao, AWS, GCP, 1Password, Bitwarden. Values fetched only when an approved run needs them. |
| 👥 **Teams** | Share through any synced folder (end-to-end encrypted and signed), or through [Unspoken Hub](#-unspoken-hub-teams-with-single-sign-on-approvals-and-audit) for SSO and four-eyes approvals. |
| 🛡️ **Hardened mode** | On Linux, the vault and session move into a system service that agents running as you can't read or ptrace. |

> [!WARNING]
> **Know the limits before you rely on it.** Unspoken protects secrets from the *conversation*: chat logs, model
> providers, output, files the agent writes. It can't protect them from code running as your OS user. Agents that can
> run shell commands as you (Claude Code, Codex, Cursor or Copilot agent mode...) are such code: a prompt-injected agent
> with a shell can read the unlocked session key and decrypt the vault, just like any other program you run. Against those,
> keep sessions short (`unlock --for 30m`, `lock`), mark important secrets sensitive, prefer the HTTP broker, and for
> real isolation run the agent in a container, VM or separate OS user that has **only** the MCP connection to Unspoken,
> or use [hardened mode](#%EF%B8%8F-hardened-mode-linux-preview-agents-cant-read-the-vault-or-the-session) on Linux.
> Each `unlock` replaces the vault's data key, so a key copied during one session can't read anything written after
> the next. Details: [What it does NOT protect against](#what-it-does-not-protect-against).

## 🚀 Quick start

```bash
unspoken setup              # wizard: master password, unlock time, first secrets, connect your AI tools (MCP)
unspoken unlock --for 8h    # let agents use secrets for a workday
```

The wizard detects installed AI tools and registers the MCP server with them. You can also do it yourself:

```bash
unspoken mcp clients                          # which supported clients are installed
unspoken mcp install vscode                   # user-level; add --scope workspace for .vscode/mcp.json
unspoken mcp install claude-code --scope workspace
unspoken mcp config --agent my-agent          # generic mcpServers JSON for any other MCP client
```

Supported clients: `vscode` (GitHub Copilot), `claude-code`, `claude-desktop`, `cursor`, `gemini`, `windsurf`, `codex`.
Existing config files are merged, not overwritten, and backed up to `*.unspoken.bak`.

## 🤖 For agents: MCP first, shell as fallback

| MCP tool | Shell equivalent | What it does |
|---|---|---|
| `unspoken_list` | `unspoken list --json` | Secrets this agent may use: names, env var names, tags, allowed hosts, whether approval is needed |
| `unspoken_http` | `unspoken http GET https://api.x.com/... --auth bearer:name` | **Unspoken makes the API call itself.** The secret never reaches any process the agent controls |
| `unspoken_run` | `unspoken run -e ENV=name -- cmd args` | Run a program with secrets as env vars. Output redacted, timeout, no shell |
| `unspoken_generate` | `unspoken set name --generate` | Create a random secret nobody ever sees (never overwrites) |
| `unspoken_status` | `unspoken status --json` | Locked or unlocked |

Errors carry the exact command the human should run (`unspoken unlock`, `unspoken approve K7Q2X`, `unspoken set name`).
`unspoken guide >> AGENTS.md` prints the same rules for agents that only have a shell.

## 🧩 MCP gateway: Unspoken in front of your other MCP servers

Most MCP setups keep tokens in plaintext in `mcp.json`, pass every response from every server straight into the chat,
and let the agent call any tool. The gateway fixes all three.

```bash
unspoken gateway import .vscode/mcp.json --dry-run    # see what would happen
unspoken gateway import .vscode/mcp.json              # human proof; moves tokens into the vault
```

```mermaid
flowchart LR
    subgraph before["❌ Before"]
        direction LR
        C1["VS Code"] --> G1["github-mcp<br/>GITHUB_TOKEN=ghp_... in plaintext mcp.json"]
    end
    subgraph after["✅ After"]
        direction LR
        C2["VS Code"] --> U["🔐 Unspoken gateway<br/>per-tool policy · approvals<br/>masking · audit on every call"]
        U --> G2["github-mcp<br/>token injected from the vault at launch"]
    end
    before ~~~ after
```

- **Import:** tokens in `env` (by name, e.g. `*_TOKEN`, `*_API_KEY`, `*PASSWORD*`, or by shape: `ghp_`, `sk-`, `xoxb-`, ...)
  and in arguments (`--api-key X`, `--token=X`) become vault secrets. The file is rewritten to list only Unspoken. The
  backup (`mcp.json.unspoken.bak`) has the tokens replaced by `{{secret:NAME}}`, so no plaintext copy is left behind.
  Remote servers (`"type": "http"` with a `url`) are imported too: credentials in their `headers` (e.g.
  `Authorization: Bearer ghp_...`) move into the vault. Legacy SSE servers and servers using client-side `${input:...}`
  variables are skipped and left in place.
- **Manual:** `unspoken gateway add github --env GITHUB_TOKEN=github-token -- npx -y @modelcontextprotocol/server-github`
  (arguments may contain `{{secret:NAME}}`).
- **Remote servers** (MCP Streamable HTTP):
  `unspoken gateway add gh --url https://api.githubcopilot.com/mcp/ --header "Authorization=Bearer {{secret:github-token}}"`.
  https only (http just for localhost); secrets only in headers, never in the URL; redirects are not followed, so the
  credential goes only to that URL; sessions are ended when the gateway stops.
- **Remote servers with OAuth sign-in:** `unspoken gateway add notion --url https://mcp.example.com/mcp --oauth`, or
  `unspoken gateway login <name>` later. Unspoken finds the server's authorization server, registers itself (or use
  `--client-id`), and you sign in in your browser (PKCE, token bound to that server). Tokens go into the vault as
  sensitive secrets and are renewed automatically before they expire.
- **Legacy SSE servers** (the 2024-11-05 HTTP+SSE transport): add `--sse`, or import `"type": "sse"` entries.
- **Tools** appear to the agent as `github__create_issue` etc., next to Unspoken's own tools. Denied tools are hidden;
  tools that need approval say so.
- **Per-tool rules** (globs on `server.tool`):
  `unspoken policy set copilot --tool-deny 'github.delete_*' --tool-approve 'github.merge_*,postgres.execute*'`
  Approvals use the same pop-up and grants as secrets.
- **Every response is masked** (all vault values plus the tokens the server was started with). Downstream stderr is
  masked too before it reaches logs. Every call is audited (`tool github.list_issues`).
- **Tamper-resistant:** the gateway config lives inside the encrypted vault. Adding or importing servers needs human proof,
  so an agent can't swap `github-mcp` for its own program to collect the token. Removing one doesn't need proof.
- If the vault is locked, only Unspoken's own tools are listed. Once you unlock, the client is told the tool list changed.
- `unspoken gateway list | test <name> | rm <name>`. `unspoken mcp --no-gateway` turns it off.

Limits: downstream servers still receive the real token (they need it to work), so a malicious MCP server isn't stopped.
Arguments with `{{secret:...}}` are visible in the process
list while the server runs; prefer `--env`. If a config file with tokens was ever committed or synced, rotate those
tokens.

## 🌐 HTTP APIs: the secret never leaves Unspoken

With `run`, the program you start receives the secret, and that program can be one the agent just wrote. For HTTP APIs
there's a stronger option: the agent *describes* the request, and Unspoken sends it.

```bash
# You (once): bind the secret to the host(s) it belongs to  [human proof]
unspoken allow-host github-token api.github.com
unspoken set stripe-key --allow-host api.stripe.com          # or bind while storing it
unspoken allow-host example-pw api.example.com --in-body       # only for APIs that need it in the URL or body

# Agent: shell or the MCP tool unspoken_http
unspoken http GET https://api.github.com/user --auth bearer:github-token
unspoken http POST https://api.stripe.com/v1/refunds -H "Authorization: Bearer {{secret:stripe-key}}" --data "charge=ch_123"
unspoken http POST https://api.example.com/login --json '{"user":"ada","password":"{{secret:example-pw}}"}'
```

| Rule | Why |
|---|---|
| A secret is only sent to **hosts it's bound to** (`api.x.com`, `*.x.com`, `host:8443`). Unbound secrets go nowhere. | A prompt-injected "send the key to evil.example" fails. Binding a host needs human proof. |
| Placeholders (`{{secret:NAME}}`) go in **headers** (or `--auth`). The URL path/query and the body need the secret's opt-in (`allow-host NAME HOST --in-body`, human proof). Never in scheme, host, port or `user:pass@`. | A value in a hostname would leak through DNS. A value in a body could be *published on the allowed host itself*: a GitHub token posted into a public gist, a Slack token into a channel. |
| **https only** (plain http only to `localhost`). Redirects are **not followed**. | No downgrade, and no "redirect the key to another host". |
| Values are filled in with the right encoding: URL-escaped in the query, JSON-escaped in `--json` bodies, line breaks rejected in headers. | No injection through odd characters in a secret. |
| The response is masked (all vault values), cookies are hidden, binary bodies aren't shown, text is capped at 64 KB. | Even an API that echoes your key back can't leak it to the chat. |
| The same policies, approvals (including the pop-up), and audit (`GET api.x.com/path`, never values) as `run`. | One set of rules for every path. |

## 👀 For humans: seeing a secret, safely

No command prints a value to the terminal you call it from. Your agent might be reading that terminal. To see a value:

| Command | How it protects you |
|---|---|
| `unspoken peek <name>` | Opens a **separate private window**. You prove you're human there (password or security key) and see the value there, for 20s or until a keypress, then the window is cleared. Your agent's terminal only sees "opened a private window". |
| `unspoken peek <name> --copy` | Human proof, then a clipboard copy that is **kept out of clipboard history and sync** and **auto-cleared** after 20s, only if you haven't copied something else since. Windows: excluded from clipboard history and cloud clipboard. macOS: marked concealed/transient for clipboard managers and limited to this Mac (no Universal Clipboard). Linux: single paste (`wl-copy --paste-once` / `xclip -loops 1`). |
| `unspoken check <name>` | "Is it this value?" Type your guess hidden; it answers *match* or *no match* and reveals nothing. |
| `unspoken peek <name> --here` | Shows the value in the current terminal, after an explicit warning. Only for terminals no agent can read. |

Why ask for **human proof** and not just "the vault is unlocked"? Agents can use an unlocked vault, but they can't
type your master password or physically touch your security key.

## 👆 Human proof: master password or physical security key

Everything that loosens security asks you to prove you're human: approving, viewing, replacing or deleting secrets,
and changing policies. Pick the method in the wizard, or later:

```bash
unspoken config                          # shows the current method and what this machine supports
unspoken config set human-proof fido2    # physical security key (YubiKey, SoloKey, ...)
unspoken config set human-proof password
unspoken verify                          # try it
```

| Method | Windows | macOS | Linux |
|---|---|---|---|
| `password` | yes | yes | yes |
| `fido2` | `webauthn.dll`, **physical keys only** (USB, NFC, BLE): touch, plus PIN if set | libfido2 tools (`brew install libfido2`) | libfido2 tools (`fido2-tools` package) |

**No face recognition, by design.** It can pass without any deliberate action, for example while you're simply looking
at the screen when an agent triggers a check. So:

- Windows Hello is not offered: Windows doesn't let an app exclude face recognition.
- At enrolment, keys registered via a phone (hybrid, which may use Face ID) or this PC's built-in authenticator are
  refused. Only USB, NFC and Bluetooth security keys are accepted.

How it works: enrolment registers a WebAuthn credential on the key for the relying party `unspoken.local`. Its public
key is stored **inside the encrypted vault**, so an agent can't swap in a key of its own. Each check signs a fresh random
challenge, and Unspoken verifies the signature itself (ES256 or RS256), plus the relying party and the user-present
flag. The credential lives on the key, so only that key can answer. The master password always works as a fallback.
The key proves you're present while the vault is unlocked. Unlocking itself always needs the master password, because
the password is what decrypts the vault.

## ✅ Agent policies and approvals

Everything that **loosens** security needs **human proof** (master password or physical security key), so a prompt-injected agent can't grant itself access.
Tightening is always cheap.

```bash
unspoken policy set copilot --allow tag:dev,tag:staging,OPENAI_* --deny tag:prod --create no
unspoken policy set default --allow tag:dev                  # agents without their own policy
unspoken protect prod-db                                     # sensitive: every use needs approval
unspoken policy set claude-code --approve tag:billing        # approval for some secrets, for one agent
unspoken policy list
```

When an agent needs a sensitive secret, an **approval window pops up** (on by default):

<p align="center"><img src="docs/assets/approval-window.svg" width="680" alt="The approval window: agent copilot asks for prod-db to run psql; keys A approve, E every use, D deny, Esc later"></p>

**Approvals cover the exact command** you saw: same program, arguments and folder.
For `http`: same method, URL, headers and body. If the agent changes anything (`select` becomes `drop table`), it needs
a new approval. The window shows the whole command, folder included; a command too long to show in full (over 4,000
characters) can't be approved at all, only denied. Press **E** (or
`approve <id> --any-command`) to allow any use of those secrets for the approval's duration, or make that the default
with `config set approval-scope secret` (human proof).

Press **A**, prove you're human (key touch or password), and the agent's waiting call **continues by itself**. It
doesn't have to stop and ask you. The window is a separate console, so the agent can neither read it nor type into it.
Without a desktop session (SSH, CI), or with `config set approval-popup off`, the agent gets an error telling it what
to ask you:

```mermaid
sequenceDiagram
    participant A as 🤖 Agent (copilot)
    participant U as 🔐 Unspoken
    participant H as 🧑 You
    A->>U: run psql with prod-db
    U-->>A: exit 5, "Human approval required for prod-db. Ask the user to run 'unspoken approve K7Q2X'"
    H->>U: unspoken requests
    U-->>H: K7Q2X  agent=copilot  secrets=prod-db  cmd=psql
    H->>U: unspoken approve K7Q2X --for 15m (human proof + confirm)
    A->>U: retry
    U-->>A: works for 15 minutes, for that agent, those secrets and that exact command only
```

**Verified agent names.** Agent names are self-declared, so a script could call itself `copilot`. Require proof:

```bash
unspoken policy set copilot --attest vscode     # must run inside a VS Code signed by Microsoft Corporation
unspoken policy set my-agent --attest-exe my-agent.exe --attest-publisher "Contoso Ltd"
```

Unspoken then checks the calling process tree: on Windows the matching program's Authenticode signature must be valid
and from that publisher; on Linux/macOS it must be installed in a system location (`/usr`, `/opt`, `/Applications`, ...).
A mismatch is refused and flagged in the audit log (`attest`). It proves "called from inside VS Code", not which
extension or terminal inside it.

**Encrypted audit log.** Secret names, details and agent names in new audit entries are encrypted to a key that lives
in the vault (`audit.pub` holds only the public half): writing works while locked, reading needs `unlock`.
`audit --verify` checks the hash chain without unlocking. If something replaces `audit.pub`, the next `unlock` notices,
restores it and warns.

## ⚙️ Settings

```bash
unspoken config                              # everything, plus available human-proof methods
unspoken config set session 8h               # default unlock duration
unspoken config set approval-popup on|off
unspoken config set approval-wait 90s        # how long an agent's call waits for the pop-up
unspoken config set approval-duration 15m    # how long an approval lasts
unspoken config set human-proof fido2
```

Plain settings live in `config.json`. The human-proof method and its key live in the encrypted vault.

## 🏦 Use the vaults you already have

Your secrets can stay in your company's vault. Unspoken links to them and fetches a value **only when an approved run
needs it**. Policies, approvals, masking and audit work exactly as for local secrets.

| Source | `source add <name> ...` | Link reference | Isolation from agents |
|---|---|---|---|
| Azure Key Vault | `--azure-keyvault <vault>` | `kv/db-password[@version]` | strong with `--auth service-principal` |
| HashiCorp Vault / OpenBao (KV 1/2) | `--hashicorp-vault https://vault:8200 --token-from <s>` or `--role-id r --secret-id-from <s>` | `hv/app/db#password[@3]` | strong |
| AWS Secrets Manager | `--aws-secrets-manager eu-west-1 --access-key-id AKIA.. --secret-key-from <s>` (or `--profile p` for the AWS CLI) | `aws/prod/db#password[@AWSPREVIOUS]` | strong with an access key |
| GCP Secret Manager | `--gcp-secret-manager <project> --key-from <service-account-key>` (or `--auth gcloud\|metadata`) | `gcp/api-key#field[@5]` | strong with a key |
| 1Password | `--1password --vault Dev --token-from <service-account-token>` (or the app, or `--connect-host`) | `op/Item/field` | strong with a service account |
| Bitwarden Secrets Manager | `--bitwarden --token-from <machine-account-token> [--project id]` | `bw/DB_URL` | strong |
| Windows Credential Manager | `--windows-credentials [--filter 'git:*']` | `wc/git:https://github.com` | **none** (convenience only) |

Credentials (`--*-from <s>`) are local Unspoken secrets, automatically marked sensitive. Unspoken talks REST to Azure,
HashiCorp, AWS (SigV4) and GCP directly, and uses the official `op` / `bws` CLIs for 1Password and Bitwarden, with the
token only in the child's environment. `#field` picks one key from a JSON secret. Modes that any process running as you
can use on its own (`az`, `aws` / `gcloud` CLI login, the 1Password app, Credential Manager) print a warning when added.

### Azure Key Vault example
```bash
# 1. Add the vault as a source (human proof required: it decides where credentials are sent)
unspoken source add kv --azure-keyvault my-company-vault                 # uses your 'az login'
unspoken source test kv                                                  # signs in, lists names, reads no values

# 2. Link secrets: one, or all of them
unspoken link prod-db kv/prod-db-password --tag prod --sensitive
unspoken link --all kv --prefix kv-

# 3. Agents use them like any other secret
unspoken run -e PGPASSWORD=prod-db -- psql -h db -U app
```

| `--auth` | When to use | Isolation from agents |
|---|---|---|
| `azure-cli` (default) | Your developer machine, after `az login` | **Weak:** an agent with a shell can run `az keyvault secret show` itself |
| `service-principal` | Recommended. `--tenant`, `--client-id`, `--client-secret-from <unspoken-secret>` | **Strong:** the client secret lives only in Unspoken and is auto-marked sensitive. Agents can't reach the vault on their own. |
| `managed-identity` | Azure VMs, App Service, Container Apps, build agents | Depends on who else runs on that machine |

The identity needs the **Key Vault Secrets User** role (or `get`/`list` access policies). Unspoken talks to the Key Vault
REST API directly (no Azure SDK, no extra dependencies). It only accepts `https://*.vault.azure.net` and sovereign-cloud
equivalents, so a token is never sent anywhere else. Linked values are never written to disk: the vault stores only the
reference, encrypted.

| Action | Needs |
|---|---|
| Use a secret (`run`), list, status, generate a **new** secret | Unlocked vault + policy allows it |
| `protect`, `deny`, `lock` (tightening) | Unlocked vault |
| `approve`, `unprotect`, `policy set/rm`, `rm`, `set --force` (replace), `peek`, `config set human-proof` | **Human proof** at an interactive terminal |

Agent names come from `--agent` in the MCP config (set by `mcp install`), `UNSPOKEN_AGENT` for shell use, or the MCP
client's name. Unknown agents get the `default` policy.

## 👥 Teams and multiple computers: a shared folder, no server

A team vault is a folder on any shared storage (OneDrive/SharePoint, an SMB share, Dropbox, a git repo). One file per
secret, so syncing rarely conflicts. Everything in it is encrypted and signed; the folder never shows secret names or values.

```bash
# Alice (first device / team admin)
unspoken team create acme "C:\Users\alice\OneDrive - Acme\unspoken-acme" --as alice
unspoken team set acme prod-db                 # typed hidden; or --generate; or: unspoken team share acme <local-secret>

# Bob (another person, or Alice's second laptop)
unspoken team join "D:\OneDrive - Acme\unspoken-acme" --as bob     # prints a code like EF35-HTUG-LH7X

# Alice, after Bob reads the code to her on a call (human proof)
unspoken team invite acme bob --code EF35-HTUG-LH7X

# Bob, once the folder has synced
unspoken team sync
unspoken link --all acme                       # agents use team secrets through links: policies, approvals, masking apply
```

- **Member keys:** each device has its own P-256 key pair (signing + key agreement), stored inside its encrypted local vault.
  The team key is wrapped separately for each member.
- **Signed history:** membership changes are a hash-chained log signed by admins (`team history`). Every secret file is
  signed by its writer (`team secrets` shows who wrote what). Each device pins the log it has verified, so a rolled-back
  or rewritten log is refused.
- **Joining** needs an out-of-band confirmation code. It binds the team to the joiner's keys, so someone who can write to
  the folder can't swap in their own keys or a fake team.
- **Removing** a member (`team remove`) starts a new team key that they never receive, and re-encrypts every entry under it.
  They keep what they already saw: the command lists those secrets for rotation (`--rotate-generated` regenerates the
  ones Unspoken generated). Also take away their access to the folder itself.
- Admitting members and sharing or replacing team secrets need human proof. Removing members doesn't (tightening).

**Approvals, single sign-on and central audit** for teams are part of [Unspoken Hub](#-unspoken-hub-teams-with-single-sign-on-approvals-and-audit),
the paid tier. A shared-folder team shares secrets; it can't require team approvals.

**Limits:** anyone with write access to the folder can delete or corrupt files (Unspoken detects it, but can't prevent
it). Deleting through Unspoken (`team rm`) leaves a signed record of who deleted what. Let one admin change membership
at a time: if two changes collide, the sync tool keeps one; `unspoken team repair <team>` (human proof) then accepts the
folder's verified log, moves the conflicted copy aside, and tells you which of your changes to redo.

## 🏢 Unspoken Hub: teams with single sign-on, approvals and audit

The Hub is Unspoken's **paid tier**: a subscription service we host (SaaS, in preparation), or a self-hosted server under
an Enterprise licence. It stores exactly the files a shared folder would, and they are already encrypted and signed on
members' devices, so the Hub **can't read secret names or values** (zero-knowledge). On top of that it adds:

- **Single sign-on** (Entra ID or any OIDC provider: signed tokens checked against the provider's keys) or **device
  tokens** for CI agents and machines without SSO. Each team lists who may reach it: `user:`, `group:`, `oid:`, `device:`.
- **Team approvals (four-eyes):** `unspoken team require acme 'tag:prod' 2` makes every use of a `prod` team secret, on
  any member's device, wait for 2 admins. The agent's call waits (up to `approval-wait`, default 90 s) while admins run
  `unspoken team approve acme <id> [--for 15m]` (human proof), and continues once enough have approved. Nobody can
  approve their own request. The rules are an admin-signed `policy.json`; each device refuses an older or deleted one.
  The Hub enforces this itself: it withholds protected secrets from a member until enough **Hub approvers** (not the
  requester) voted, so a patched client can't skip it. The Hub sees only opaque file ids and who voted, never names or values.
- **Atomic membership changes** (no sync conflicts), revocable devices, and an **access audit** (`GET /v1/audit`,
  JSON lines) your SIEM can pull.
- **Teams/Slack notifications** for join and approval requests. Approving still happens with human proof on an admin's
  own device; the Hub can't approve anything.

```bash
# Server operator
unspoken-hub oidc set --authority https://login.microsoftonline.com/<tenant>/v2.0 --audience api://unspoken-hub \
                      --client-id <public-client-id> --scope api://unspoken-hub/access
unspoken-hub team add acme --member group:<entra-group-id> --webhook https://<teams-or-slack-webhook>
unspoken-hub team approver add acme group:<security-admins-group-id>   # whose votes release protected secrets
unspoken-hub device add build-agent-1        # prints a device token once; then: team member add acme device:build-agent-1
unspoken-hub serve --urls https://0.0.0.0:8443   # or behind a TLS reverse proxy

# Members
unspoken hub login https://hub.contoso.com   # SSO in the browser (device code); or --token-stdin with a device token
unspoken team create acme https://hub.contoso.com/acme      # first member; others: unspoken team join https://hub.contoso.com/acme
```

Everything else (invite codes, `team set`, `link`, removal with a new key) works exactly as with a folder. On the hosted
service your organization has its own address, `https://<hub>/t/<organization>`: sign in with
`unspoken hub login https://<hub>/t/<organization>` and use team locations like `https://<hub>/t/<organization>/acme`.
`team secrets` tells you how many protected secrets the Hub withholds from your device until approved.

**Organization policy (Business plan):** your organization's admins can publish an agent-policy baseline on the Hub, e.g.
"no agent may use `tag:prod` secrets" or "copilot needs approval for `billing-*` and must run inside a signed VS Code".
Your device fetches it when you sign in, on every `unlock`, and with `unspoken hub policy`, and adds it on top of your own
policies. It can only add restrictions: a Hub can't use it to give agents more access. `unspoken policy list` shows the
combined result.

## ⏱️ Short-lived credentials: minted per use, revoked right after

A *dynamic secret* has no stored value. Each approved use mints a fresh credential and Unspoken revokes it as soon as the
command or request finishes. If a value leaks anyway, it's already dead.

```bash
# You (human proof): the admin credential that mints logins stays in Unspoken, auto-marked sensitive
unspoken set pg-admin --sensitive
unspoken dynamic add pg --postgres db.example.com/app --admin-user postgres --admin-password-from pg-admin --grant app_readonly --ttl 15m
unspoken dynamic test pg                    # mints and revokes once; shows nothing

# Agent: a temporary login exists only while psql runs (PGHOST, PGUSER, ... are set for you)
unspoken run -e PGPASSWORD=pg -- psql -c "select count(*) from orders"
```

| Kind | What each use gets | Revoked after use |
|---|---|---|
| `--postgres host[:port]/db` | a `LOGIN` role in your `--grant` roles, `VALID UNTIL` now + ttl (server-side backstop); via `psql` | sessions ended, role dropped |
| `--sqlserver server[,port]/db` | a login + database user (or `--contained` user for Azure SQL) in your `--grant` roles; via `sqlcmd` | sessions killed, user and login dropped |
| `--azure-token <resource>` | an Entra access token for that resource (managed identity, service principal, or Azure CLI) | expires on its own (Entra: ~60-90 min) |
| `--aws-assume-role <arn>` | an STS session (`AWS_ACCESS_KEY_ID`, `AWS_SESSION_TOKEN` set for you; min. 15 min) | expires on its own |
| `--hashicorp-creds <source>/<path>` | a HashiCorp Vault dynamic secret (database, aws, ...), `--env PGUSER=username` maps fields | lease revoked |

A crash can't leave logins behind: every minted credential is a *lease* in the vault until it's revoked, and expired
leases are revoked on the next use. `unspoken leases` shows them; `--sweep` revokes expired ones now. Unspoken only ever
drops roles and logins it created (`unspoken_` + 10 random characters). Admin passwords reach `psql` / `sqlcmd` only
through their environment; generated passwords only through stdin.

## 📖 All commands

<details>
<summary>Show the full command list and exit codes</summary>

```text
setup | unlock [--for 8h] | lock | status [--json] | passwd
set <name> [--generate] [--tag t] [--desc d] [--sensitive] [--force] | import <file.env> [--only K,..] | list [--json] | rm <name>
peek <name> [--copy|--here] | check <name>
policy list|set|rm [--attest vscode] | protect <name> | unprotect <name> | requests | approve <id> [--for 15m] [--any-command] | deny <id>
config [set <key> <value> | test human-proof] | verify
source add|list|test|rm | link <name> <source>/<secret>[@version] | link --all <source>
team create|join|requests|invite|remove|sync|list|secrets|history|set|share|rm|leave|require|policy|approvals|approve|deny|repair
dynamic add|list|test | leases [--sweep|--revoke-all]
http <METHOD> <URL> [-H ..] [--auth ..] [--json ..|--data ..] | allow-host <name> <host> | deny-host <name> <host>
gateway import <mcp.json> [--dry-run] | gateway add <name> [--env VAR=secret] -- <cmd> | gateway add <name> --url <https> [--header H=V]
gateway list|test|rm
run [-e ENV[=name]]... [--tag t] [--timeout 10m] [--tty] [--sandbox proxy|offline] -- <cmd> [args] | audit [--last N] [--json] [--verify]
mcp [--agent name] | mcp install <client> [--scope user|workspace] [--agent name] | mcp clients | mcp config | guide
```

Exit codes: `0` ok, `1` error, `2` usage / needs a human, `3` locked or no vault, `4` not found,
`5` approval required, `6` denied by policy. `run` returns the child's exit code.

</details>

## 🛡️ Hardened mode (Linux preview): agents can't read the vault or the session

In the default (portable) mode, the vault and the unlocked session belong to your OS user, so anything running as you,
including a prompt-injected agent with a shell, can read the session key. Hardened mode moves both into a system
service running as its own account:

```bash
sudo unspoken service install      # service account 'unspoken', systemd unit, moves your existing vault in
unspoken unlock                    # as you, same commands as before
unspoken mcp install <client>      # again, so AI tools start the root-owned client
unspoken config set human-proof fido2   # recommended, see below
```

```mermaid
flowchart TB
    subgraph user["👤 Your OS user"]
        direction LR
        Agent["🤖 AI agent / shell"] --> Client["unspoken client<br/>root-owned · non-dumpable"]
        Child["⚙️ programs started by run<br/>as you, output masked"]
    end
    subgraph svc["🔐 Service account 'unspoken'"]
        direction LR
        Service["unspoken service"] --> Vault[("vault + unlocked session<br/>/var/lib/unspoken/users/#lt;uid#gt;")]
    end
    Client -->|"unix socket: the kernel reports the caller's uid (SO_PEERCRED)"| Service
    Service -.->|starts| Child
    Agent -.-x|"can't read, can't ptrace"| Vault
```

- Every `unspoken` command becomes a thin client. It connects to `/run/unspoken/unspoken.sock`, and the kernel tells the
  service who connected (`SO_PEERCRED`). That uid alone picks the vault (`/var/lib/unspoken/users/<uid>`, readable
  only by the service). Programs started by `run`, the gateway's MCP servers and `run --tty` still run **as you**, in
  your folder, with output masked as before.
- Agents running as you can't read the vault or the session, can't ptrace the service, and can't ptrace the client
  while you type a password. The client is root-owned, reads its settings only from root-owned
  `/etc/unspoken/service.json`, and is marked non-dumpable. Master-password guesses are limited per vault: one at a
  time, five free, then an exponential wait (up to 15 minutes).
- Root never touches files in your home during install/uninstall: a helper running as you copies regular files only
  (no symlinks).
- `unspoken service status` shows the mode. `sudo unspoken service uninstall` copies every vault back to its owner.

**It only works if your user can't become root without a password.** Members of `docker` (rootful), `lxd`,
`incus-admin`, `libvirt` or `disk`, and users with `NOPASSWD` sudo rules, can read any file as root, for example
through a container that mounts the host's disk. So can every agent running as them. Unspoken checks this: `service
install` refuses (unless `--accept-root-equivalent`), and `unspoken status`, `service status` and `setup` say
"NOT effective" with the reason. Fix one of: leave the group (`sudo gpasswd -d $USER docker`, log in again, use `sudo
docker`), switch to rootless Docker/Podman, remove `NOPASSWD` rules, or run your agents as a separate OS user that has
none of these.

Limits (MVP): Linux with systemd only. Shared-folder teams are off (Hub teams work). Sources that use your CLI logins
(`az`, `gcloud`, `aws`, `op`) don't see them, so use credentials stored in Unspoken. Process attestation (`--attest`)
fails closed. `run` without `--tty` gets piped stdin. A password typed on a desktop shared with agents can still be
keylogged, and a program could pose as the `unspoken` prompt: a FIDO2 key touch can't be replayed.

## 🔒 How it protects secrets

| Leak path | Protection |
|---|---|
| Chat log / model provider | Values never returned by any MCP tool or command. `run` output is redacted: raw, Base64/Base64url (also inside longer encoded text such as `Basic user:token`), URL-encoded, hex and JSON-escaped forms, even across output chunks, for **every** vault secret, not only the injected ones. |
| Shell history, process list | Values are never arguments. They're passed to children through the environment only. |
| `/tmp`, `%TEMP%` | Never used. Atomic writes go next to the target, in the private vault folder. |
| Vault file, backups, sync | AES-256-GCM. A random 256-bit data key is wrapped by PBKDF2-SHA256 (600k iterations). Secret names, policies, requests and grants are all inside the encrypted payload. Tampering is detected. |
| Unlocked session | Windows: DPAPI (bound to your user account and machine). macOS: login Keychain. Linux: owner-only file in RAM-backed `$XDG_RUNTIME_DIR`, or, in **hardened mode**, inside a separate service account agents can't read. Expires automatically. `lock` ends it now. Every `unlock` (and `passwd`) re-encrypts the vault under a **new data key**, so a session key copied earlier stops working. |
| Clipboard | Windows: excluded from clipboard history and cloud sync. macOS: concealed/transient, this Mac only. Conditional auto-clear on both. Single paste on Linux. |
| Prompt injection ("use prod-db") | Per-agent allow/deny lists, sensitive secrets, approvals bound to agent + secret + time window. |
| "Who used my key?" | Hash-chained audit log (`audit --verify`). Records agent, secret **names**, program name, never values; names are encrypted, readable only when unlocked. |
| MCP stdin | Child processes get an empty, closed stdin, so they can't read or corrupt the protocol channel. |
| Interactive programs (`run --tty`) | A real terminal (ConPTY on Windows, `script` on Linux/macOS); output still redacted. Output that pauses for over 0.3 s halfway through a value is shown anyway (prompts must not hang). |
| Orphaned children | Windows: every child joins a kill-on-close job, so `run` children and gateway servers die with Unspoken instead of living on with secrets in their environment. |
| Where children can send secrets | **Sandbox, default `proxy`:** a command that holds secrets gets HTTPS_PROXY pointing at a per-run Unspoken proxy that only opens tunnels to the hosts those secrets are bound to (`allow-host`); plain HTTP is refused and blocked hosts are reported. **`--sandbox offline`** (or `config set sandbox offline`): no network at all (Windows AppContainer, Linux network namespace via `unshare`, macOS `sandbox-exec`); on Windows the working folder is granted to the sandbox once. Commands and agents can only tighten the setting; loosening it needs human proof. |
| Supply chain | No third-party packages. Only the .NET runtime plus Microsoft's `ProtectedData`. Trim- and AOT-compatible. |

### What it does NOT protect against

Full threat model, per attacker: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

- **Code running as your user while the vault is unlocked, including an agent with shell access.** It can read the
  session key and decrypt the vault (values, policies, grants), edit config files, or claim another agent's name
  (unless the agent's policy requires attestation, see `--attest`). Coding agents that run shell commands as you fall in
  this group once they're prompt-injected. Unspoken stops **accidental** leaks and prompt injection through its own
  interfaces (MCP tools, `unspoken` commands); it is not a sandbox. Keep sessions short, `lock` when done, and run
  agents you don't fully trust in a container, VM or separate OS user with only the MCP connection to Unspoken.
  Each `unlock` replaces the data key, which limits a copied key to the vault as it was during that session.
  On Linux, **hardened mode** (`sudo unspoken service install`) closes the session-key and vault-file part of this:
  same-user code can then only *use* secrets the way agents are allowed to, not read them.
- **Agent names are labels.** Without `--attest`, any agent can claim any name and get that name's policy and approvals;
  `policy set` and `policy list` say so. Keep `default` at least as strict as any unattested named policy.
- **A child process that deliberately transforms or exfiltrates a secret.** The proxy sandbox stops programs that
  honour proxy settings from reaching unbound hosts, but a program can open raw sockets and ignore it; `--sandbox
  offline` stops all network use. Neither stops it from writing the value to a file. Only inject secrets into commands
  you'd trust with them anyway.
- **Screen-reading / computer-use agents** can see a `peek` window. Don't peek while such an agent is active.
- The **audit log** keeps action, time, user and success in plaintext (it must be writable while locked); secret names, details and agent names are encrypted.
- **A forgotten master password.** There is no recovery and no backdoor.
- **A removed team member's memory.** They keep every team value they could read before removal; rotate those.
- **Memory forensics.** .NET strings can't be reliably wiped. Key material in byte arrays is zeroed after use.

## 📁 Files

<details>
<summary>Where Unspoken keeps its files, and macOS notes</summary>

| | Windows | macOS | Linux |
|---|---|---|---|
| Vault, config, audit | `%LOCALAPPDATA%\Unspoken\` | `~/Library/Application Support/Unspoken/` | `$XDG_DATA_HOME/unspoken/` (`~/.local/share/unspoken/`) |
| Unlocked session | `%LOCALAPPDATA%\Unspoken\session\` (DPAPI) | login Keychain, item `unspoken-session` (fallback: `session/` folder, owner-only) | `$XDG_RUNTIME_DIR/unspoken/<id>/` (RAM) |
| Private window (`peek`, approvals) | new console window | new Terminal.app window | your terminal emulator |

Set `UNSPOKEN_HOME` to use another vault folder. `mcp install` passes it on to the MCP config.

### macOS notes

- Binaries built on Windows/Linux aren't signed. On the Mac, run once: `xattr -d com.apple.quarantine ./unspoken && codesign -s - ./unspoken`
  (ad-hoc signature; Apple Silicon requires one). Signed and notarized builds come with the release work (M10).
- Security keys: `brew install libfido2`. Homebrew's folders are found even when an AI app was started from the Dock.
- The first Keychain access may ask "unspoken wants to use your confidential information". Choose **Always Allow**
  for the `security` tool.
- Over SSH (no desktop session), approvals and `peek` fall back to the terminal flow (`unspoken approve <id>`, `--copy`).

</details>

## 🔨 Build

```bash
dotnet test Unspoken.slnx                     # set UNSPOKEN_TEST_CLIPBOARD=1 to include the real-clipboard test
dotnet publish src/Unspoken.Cli -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~16 MB
dotnet publish src/Unspoken.Cli -c Release -r osx-arm64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~16 MB (Apple Silicon)
dotnet publish src/Unspoken.Cli -c Release -r osx-x64   --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~17 MB (Intel)
dotnet publish src/Unspoken.Cli -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~18 MB
```

## 📦 Releases

`./build/release.ps1` builds trimmed single-file binaries for Windows, Linux and macOS (x64 + arm64), archives them,
and writes `SHA256SUMS.txt`, a CycloneDX SBOM (`sbom.cdx.json`) and winget / Homebrew manifests into `dist/`
(plus `.deb` packages when run on Linux). Signing: `-SignWindows -CertThumbprint ...` (Authenticode) and
`-SignMac` (Developer ID + notarization, on a Mac). Pushing a `v*` tag runs the same script in GitHub Actions and
creates a **draft** release.

Verify a download: `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux/macOS) or compare
`(Get-FileHash <file>).Hash` with the list (Windows).

## 💼 Editions

| | **Unspoken CLI** (free, Apache-2.0) | **Unspoken Hub** (subscription) |
|---|---|---|
| Who | Every developer | Teams and companies |
| What | Local vault, MCP server, `run` / `http` broker, MCP gateway, all vault sources, short-lived credentials, personal policies and approvals, encrypted audit, shared-folder teams (create, join, invite, share, remove) | Everything in the CLI, plus: single sign-on, **team approval rules and four-eyes votes**, Teams/Slack approval routing, device management and offboarding, central audit and SIEM export, admin web console, compliance reports, central policy distribution |
| Price | Free | Starter free (3 people); Team €9 and Business €18 per active person per month (€7 / €15 billed yearly); Enterprise custom. AI agents, CI and servers are free. 30-day trial, no card. |
| How | Download and run | Hosted SaaS (in preparation) or self-hosted Enterprise licence |

## 🚨 Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Threat model: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## 📄 License

Open core. Everything in this repository (`unspoken`, `src/Unspoken.Core`, `src/Unspoken.Sources`, `src/Unspoken.Cli`,
tests) is licensed under the [Apache License 2.0](LICENSE), including the client side of the Hub protocol
(`HubClient`). The Unspoken Hub server is a separate proprietary product, offered as a subscription service or under a
commercial licence; its source is not public. Copyright 2026 Nikolay Dimchev.

## 🧭 Status and roadmap

**0.17.0 preview.** Not independently audited. Windows and Linux are tested (Linux on Arch and Debian, including
hardened mode, which is a **Linux preview**). **macOS builds cleanly but has not been run yet**; its platform logic
(paths, Terminal script quoting, config locations) is unit-tested.
FIDO2 enrolment/verification against a **real** security key has not been run yet: the verifier is
tested with real signatures from software authenticators, and the native API binding is tested, but no key has been
touched.

Next:

- **macOS verification** on a real machine (Keychain session, Terminal window, pasteboard, libfido2).
- **Hardened mode for Windows and macOS.**
- **Hands-on verification** of FIDO2 keys, the approval pop-up and Azure Key Vault on real hardware/accounts.
- **Touch ID** (fingerprint) as a macOS human-proof method.
- **PTY passthrough** for `run`, so interactive programs work.
- Unlock with a security key (FIDO2 hmac-secret / PRF) instead of the password. Linux kernel keyring for sessions.
- Native AOT builds; publishing the signed releases and `winget` / Homebrew / `apt` packages (tooling is ready, see Releases).
