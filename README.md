# Unspoken

**Your AI agents get access, not secrets.**

AI agents (Copilot, Claude, Codex, Cursor, Gemini, local LLMs...) see everything that passes through their tools. Command
output becomes part of the chat, gets sent to the model provider, and lands in logs and history. "Read the key from
`.env`" or "print the token" leaks it.

Unspoken is a small, single-file .NET 10 CLI and MCP server for Windows, macOS and Linux. The agent asks for a secret **by
name**. Unspoken injects the value straight into the one process that needs it, and masks the value in everything that
process prints. The agent gets the work done. The value never enters the conversation.

```text
agent ──MCP: unspoken_run {command:"python", env:{OPENAI_API_KEY:"openai"}}──► unspoken
                                                                                  │ policy check / approval
                                                                                  │ env var (in memory only)
                                                                                  ▼
agent ◄── "…[unspoken:openai]…" ◄── redactor ◄── stdout/stderr ◄── python app.py
```

## Quick start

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

## For agents: MCP first, shell as fallback

| MCP tool | Shell equivalent | What it does |
|---|---|---|
| `unspoken_list` | `unspoken list --json` | Secrets this agent may use: names, env var names, tags, allowed hosts, whether approval is needed |
| `unspoken_http` | `unspoken http GET https://api.x.com/... --auth bearer:name` | **Unspoken makes the API call itself.** The secret never reaches any process the agent controls |
| `unspoken_run` | `unspoken run -e ENV=name -- cmd args` | Run a program with secrets as env vars. Output redacted, timeout, no shell |
| `unspoken_generate` | `unspoken set name --generate` | Create a random secret nobody ever sees (never overwrites) |
| `unspoken_status` | `unspoken status --json` | Locked or unlocked |

Errors carry the exact command the human should run (`unspoken unlock`, `unspoken approve K7Q2X`, `unspoken set name`).
`unspoken guide >> AGENTS.md` prints the same rules for agents that only have a shell.

## MCP gateway: Unspoken in front of your other MCP servers

Most MCP setups keep tokens in plaintext in `mcp.json`, pass every response from every server straight into the chat,
and let the agent call any tool. The gateway fixes all three.

```bash
unspoken gateway import .vscode/mcp.json --dry-run    # see what would happen
unspoken gateway import .vscode/mcp.json              # human proof; moves tokens into the vault
```

```text
before:  VS Code ──► github-mcp (GITHUB_TOKEN=ghp_... in mcp.json)
after:   VS Code ──► unspoken ──► github-mcp (token injected from the vault at launch)
                        └─ per-tool policy · approvals · masking · audit on every call
```

- **Import:** tokens in `env` (by name, e.g. `*_TOKEN`, `*_API_KEY`, `*PASSWORD*`, or by shape: `ghp_`, `sk-`, `xoxb-`, ...)
  and in arguments (`--api-key X`, `--token=X`) become vault secrets. The file is rewritten to list only Unspoken. The
  backup (`mcp.json.unspoken.bak`) has the tokens replaced by `{{secret:NAME}}`, so no plaintext copy is left behind.
  Remote (`url`) servers and servers using client-side `${input:...}` variables are skipped and left in place.
- **Manual:** `unspoken gateway add github --env GITHUB_TOKEN=github-token -- npx -y @modelcontextprotocol/server-github`
  (arguments may contain `{{secret:NAME}}`).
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
Remote (HTTP/SSE) downstream servers aren't supported yet. Arguments with `{{secret:...}}` are visible in the process
list while the server runs; prefer `--env`. If a config file with tokens was ever committed or synced, rotate those
tokens.

## HTTP APIs: the secret never leaves Unspoken

With `run`, the program you start receives the secret, and that program can be one the agent just wrote. For HTTP APIs
there's a stronger option: the agent *describes* the request, and Unspoken sends it.

```bash
# You (once): bind the secret to the host(s) it belongs to  [human proof]
unspoken allow-host github-token api.github.com
unspoken set stripe-key --allow-host api.stripe.com          # or bind while storing it

# Agent: shell or the MCP tool unspoken_http
unspoken http GET https://api.github.com/user --auth bearer:github-token
unspoken http POST https://api.stripe.com/v1/refunds -H "Authorization: Bearer {{secret:stripe-key}}" --data "charge=ch_123"
unspoken http POST https://api.example.com/login --json '{"user":"ada","password":"{{secret:example-pw}}"}'
```

| Rule | Why |
|---|---|
| A secret is only sent to **hosts it's bound to** (`api.x.com`, `*.x.com`, `host:8443`). Unbound secrets go nowhere. | A prompt-injected "send the key to evil.example" fails. Binding a host needs human proof. |
| Placeholders (`{{secret:NAME}}`) are only allowed in **headers, query and body**, never in scheme, host, port or `user:pass@`. | A value in a hostname would leak through DNS before any request is made. |
| **https only** (plain http only to `localhost`). Redirects are **not followed**. | No downgrade, and no "redirect the key to another host". |
| Values are filled in with the right encoding: URL-escaped in the query, JSON-escaped in `--json` bodies, line breaks rejected in headers. | No injection through odd characters in a secret. |
| The response is masked (all vault values), cookies are hidden, binary bodies aren't shown, text is capped at 64 KB. | Even an API that echoes your key back can't leak it to the chat. |
| The same policies, approvals (including the pop-up), and audit (`GET api.x.com/path`, never values) as `run`. | One set of rules for every path. |

## For humans: seeing a secret, safely

No command prints a value to the terminal you call it from. Your agent might be reading that terminal. To see a value:

| Command | How it protects you |
|---|---|
| `unspoken peek <name>` | Opens a **separate private window**. You prove you're human there (password or security key) and see the value there, for 20s or until a keypress, then the window is cleared. Your agent's terminal only sees "opened a private window". |
| `unspoken peek <name> --copy` | Human proof, then a clipboard copy that is **kept out of clipboard history and sync** and **auto-cleared** after 20s, only if you haven't copied something else since. Windows: excluded from clipboard history and cloud clipboard. macOS: marked concealed/transient for clipboard managers and limited to this Mac (no Universal Clipboard). Linux: single paste (`wl-copy --paste-once` / `xclip -loops 1`). |
| `unspoken check <name>` | "Is it this value?" Type your guess hidden; it answers *match* or *no match* and reveals nothing. |
| `unspoken peek <name> --here` | Shows the value in the current terminal, after an explicit warning. Only for terminals no agent can read. |

Why ask for **human proof** and not just "the vault is unlocked"? Agents can use an unlocked vault, but they can't
type your master password or physically touch your security key.

## Human proof: master password or physical security key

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

## Agent policies and approvals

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

```text
┌ Unspoken - an AI agent is asking for a secret ─────────┐
│  Agent:    copilot                                     │
│  Secrets:  prod-db                                     │
│  Command:  psql                                        │
│  [A] approve for 15m    [D] deny    [Esc] decide later │
└────────────────────────────────────────────────────────┘
```

Press **A**, prove you're human (key touch or password), and the agent's waiting call **continues by itself**. It
doesn't have to stop and ask you. The window is a separate console, so the agent can neither read it nor type into it.
Without a desktop session (SSH, CI), or with `config set approval-popup off`, the agent gets an error telling it what
to ask you:

```text
agent:  → "Human approval required for: prod-db. Ask the user to run 'unspoken approve K7Q2X' …"   (exit 5)
you:    unspoken requests                 # K7Q2X  agent=copilot  secrets=prod-db  cmd=psql
        unspoken approve K7Q2X --for 15m  # human proof + confirm
agent:  retries → works for 15 minutes, for that agent and those secrets only
```

## Settings

```bash
unspoken config                              # everything, plus available human-proof methods
unspoken config set session 8h               # default unlock duration
unspoken config set approval-popup on|off
unspoken config set approval-wait 90s        # how long an agent's call waits for the pop-up
unspoken config set approval-duration 15m    # how long an approval lasts
unspoken config set human-proof fido2
```

Plain settings live in `config.json`. The human-proof method and its key live in the encrypted vault.

## Use the vaults you already have (Azure Key Vault)

Your secrets can stay in your company's vault. Unspoken links to them and fetches a value **only when an approved run
needs it**. Policies, approvals, masking and audit work exactly as for local secrets.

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

## All commands

```text
setup | unlock [--for 8h] | lock | status [--json] | passwd
set <name> [--generate] [--tag t] [--desc d] [--sensitive] [--force] | import <file.env> [--only K,..] | list [--json] | rm <name>
peek <name> [--copy|--here] | check <name>
policy list|set|rm | protect <name> | unprotect <name> | requests | approve <id> [--for 15m] | deny <id>
config [set <key> <value> | test human-proof] | verify
source add|list|test|rm | link <name> <source>/<secret>[@version] | link --all <source>
http <METHOD> <URL> [-H ..] [--auth ..] [--json ..|--data ..] | allow-host <name> <host> | deny-host <name> <host>
gateway import <mcp.json> [--dry-run] | gateway add <name> [--env VAR=secret] -- <cmd> | gateway list|test|rm
run [-e ENV[=name]]... [--tag t] [--timeout 10m] -- <cmd> [args] | audit [--last N] [--json] [--verify]
mcp [--agent name] | mcp install <client> [--scope user|workspace] [--agent name] | mcp clients | mcp config | guide
```

Exit codes: `0` ok, `1` error, `2` usage / needs a human, `3` locked or no vault, `4` not found,
`5` approval required, `6` denied by policy. `run` returns the child's exit code.

## How it protects secrets

| Leak path | Protection |
|---|---|
| Chat log / model provider | Values never returned by any MCP tool or command. `run` output is redacted: raw, Base64 and URL-encoded forms, even across output chunks, for **every** vault secret, not only the injected ones. |
| Shell history, process list | Values are never arguments. They're passed to children through the environment only. |
| `/tmp`, `%TEMP%` | Never used. Atomic writes go next to the target, in the private vault folder. |
| Vault file, backups, sync | AES-256-GCM. A random 256-bit data key is wrapped by PBKDF2-SHA256 (600k iterations). Secret names, policies, requests and grants are all inside the encrypted payload. Tampering is detected. |
| Unlocked session | Windows: DPAPI (bound to your user account and machine). macOS: login Keychain. Linux: owner-only file in RAM-backed `$XDG_RUNTIME_DIR`. Expires automatically. `lock` ends it now. |
| Clipboard | Windows: excluded from clipboard history and cloud sync. macOS: concealed/transient, this Mac only. Conditional auto-clear on both. Single paste on Linux. |
| Prompt injection ("use prod-db") | Per-agent allow/deny lists, sensitive secrets, approvals bound to agent + secret + time window. |
| "Who used my key?" | Hash-chained audit log (`audit --verify`). Records agent, secret **names**, program name, never values. |
| MCP stdin | Child processes get an empty, closed stdin, so they can't read or corrupt the protocol channel. |
| Supply chain | No third-party packages. Only the .NET runtime plus Microsoft's `ProtectedData`. Trim- and AOT-compatible. |

### What it does NOT protect against

- **Malicious code running as your user while the vault is unlocked.** It can read the session key, edit config files,
  or claim another agent's name. Agent names are labels, not authentication. Unspoken stops **accidental** leaks and
  **naive prompt injection** by cooperating agents. It is not a sandbox. Keep sessions short, `lock` when done, and run
  untrusted agents in a container or VM.
- **A child process that deliberately transforms or exfiltrates a secret** (reverses it, sends it over the network).
  Only inject secrets into commands you'd trust with them anyway.
- **Screen-reading / computer-use agents** can see a `peek` window. Don't peek while such an agent is active.
- The **audit log is plaintext** (it must be readable while locked), so it shows secret **names** and agent names, never values.
- **A forgotten master password.** There is no recovery and no backdoor.
- **Memory forensics.** .NET strings can't be reliably wiped. Key material in byte arrays is zeroed after use.

## Files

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

## Build

```bash
dotnet test Unspoken.slnx                     # set UNSPOKEN_TEST_CLIPBOARD=1 to include the real-clipboard test
dotnet publish src/Unspoken.Cli -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~16 MB
dotnet publish src/Unspoken.Cli -c Release -r osx-arm64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~16 MB (Apple Silicon)
dotnet publish src/Unspoken.Cli -c Release -r osx-x64   --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~17 MB (Intel)
dotnet publish src/Unspoken.Cli -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~18 MB
```

## Status and roadmap

**0.8.0 preview.** Not independently audited. Windows is tested. **macOS and Linux build cleanly but have not been run
yet** (no Mac or Linux machine was available). Their platform logic (paths, Terminal script quoting, config locations)
is unit-tested.
FIDO2 enrolment/verification against a **real** security key has not been run yet: the verifier is
tested with real signatures from software authenticators, and the native API binding is tested, but no key has been
touched. See [docs/HANDOFF.md](docs/HANDOFF.md).

Next:

- **macOS and Linux verification** on real machines (Keychain session, Terminal window, pasteboard, libfido2; Linux sessions, file modes, terminal emulators, clipboard tools).
- **Full development plan: [docs/ROADMAP.md](docs/ROADMAP.md)** (HTTP broker, MCP gateway, teams, more vault sources, short-lived credentials, ...).
- **Hands-on verification** of FIDO2 keys, the approval pop-up and Azure Key Vault on real hardware/accounts.
- **Touch ID** (fingerprint) as a macOS human-proof method.
- **PTY passthrough** for `run`, so interactive programs work.
- Unlock with a security key (FIDO2 hmac-secret / PRF) instead of the password. Linux kernel keyring for sessions.
- Native AOT builds, signed and notarized releases, `winget` / Homebrew / `apt` packages.
