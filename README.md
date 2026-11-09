# Unspoken

**Secrets your AI agents can use but never see.**

AI agents (Copilot, Claude, Codex, Cursor, Gemini, local LLMs...) see everything that passes through their tools. Command
output becomes part of the chat, gets sent to the model provider, and lands in logs and history. "Read the key from
`.env`" or "print the token" leaks it.

Unspoken is a small, single-file .NET 10 CLI and MCP server for Windows and Linux. The agent asks for a secret **by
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
| `unspoken_list` | `unspoken list --json` | Secrets this agent may use: names, env var names, tags, whether approval is needed |
| `unspoken_run` | `unspoken run -e ENV=name -- cmd args` | Run a program with secrets as env vars. Output redacted, timeout, no shell |
| `unspoken_generate` | `unspoken set name --generate` | Create a random secret nobody ever sees (never overwrites) |
| `unspoken_status` | `unspoken status --json` | Locked or unlocked |

Errors carry the exact command the human should run (`unspoken unlock`, `unspoken approve K7Q2X`, `unspoken set name`).
`unspoken guide >> AGENTS.md` prints the same rules for agents that only have a shell.

## For humans: seeing a secret, safely

No command prints a value to the terminal you call it from. Your agent might be reading that terminal. To see a value:

| Command | How it protects you |
|---|---|
| `unspoken peek <name>` | Opens a **separate private window**. You prove you're human there (password, Hello or key) and see the value there, for 20s or until a keypress, then the window is cleared. Your agent's terminal only sees "opened a private window". |
| `unspoken peek <name> --copy` | Human proof, then a clipboard copy that is **excluded from Windows clipboard history and cloud sync** and **auto-cleared** after 20s, only if you haven't copied something else since. Linux: single-paste (`wl-copy --paste-once` / `xclip -loops 1`). |
| `unspoken check <name>` | "Is it this value?" Type your guess hidden; it answers *match* or *no match* and reveals nothing. |
| `unspoken peek <name> --here` | Shows the value in the current terminal, after an explicit warning. Only for terminals no agent can read. |

Why ask for **human proof** and not just "the vault is unlocked"? Agents can use an unlocked vault, but they can't
type your master password, put a finger on your fingerprint reader, or touch your security key.

## Human proof: password, Windows Hello or security key

Everything that loosens security asks you to prove you're human: approving, viewing, replacing or deleting secrets,
and changing policies. Pick the method in the wizard, or later:

```bash
unspoken config                                   # shows the current method and what this machine supports
unspoken config set human-proof windows-hello     # fingerprint, face or PIN
unspoken config set human-proof fido2             # security key (YubiKey, SoloKey, ...)
unspoken config set human-proof password
unspoken verify                                   # try it
```

| Method | Windows | Linux |
|---|---|---|
| `password` | yes | yes |
| `windows-hello` | `webauthn.dll` platform authenticator, user verification required | — |
| `fido2` | `webauthn.dll`, roaming authenticator (touch, plus PIN if set) | libfido2 tools (`fido2-token`, `fido2-cred`, `fido2-assert`) |

How it works: enrolment registers a WebAuthn credential for the relying party `unspoken.local`. Its public key is stored
**inside the encrypted vault**, so an agent can't swap in a key of its own. Each check signs a fresh random challenge,
and Unspoken verifies the signature itself (ES256 or RS256), plus the relying party and the user-present /
user-verified flags. The master password always works as a fallback. Hello and security keys prove you're present
while the vault is unlocked. Unlocking itself always needs the master password, because the password is what decrypts
the vault.

> Tip: prefer fingerprint, PIN or a security-key **touch** over Windows Hello **face**. Face recognition can pass
> passively while you're looking at the screen. The approval pop-up below mitigates this, because you must press **A**
> in a window the agent can't type into.

## Agent policies and approvals

Everything that **loosens** security needs **human proof** (password, Windows Hello or security key), so a prompt-injected agent can't grant itself access.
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

Press **A**, prove you're human (Hello / key / password), and the agent's waiting call **continues by itself**. It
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
unspoken config set human-proof windows-hello
```

Plain settings live in `config.json`. The human-proof method and its key live in the encrypted vault.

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
| Unlocked session | Windows: DPAPI (bound to your user account and machine). Linux: owner-only file in RAM-backed `$XDG_RUNTIME_DIR`. Expires automatically. `lock` ends it now. |
| Clipboard | Excluded from Windows clipboard history and cloud sync, conditional auto-clear. Single paste on Linux. |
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

| | Windows | Linux |
|---|---|---|
| Vault, config, audit | `%LOCALAPPDATA%\Unspoken\` | `$XDG_DATA_HOME/unspoken/` (`~/.local/share/unspoken/`) |
| Unlocked session | `%LOCALAPPDATA%\Unspoken\session\` (DPAPI) | `$XDG_RUNTIME_DIR/unspoken/<id>/` (RAM) |

Set `UNSPOKEN_HOME` to use another vault folder. `mcp install` passes it on to the MCP config.

## Build

```bash
dotnet test Unspoken.slnx                     # set UNSPOKEN_TEST_CLIPBOARD=1 to include the real-clipboard test
dotnet publish src/Unspoken.Cli -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~14 MB
dotnet publish src/Unspoken.Cli -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true   # ~16 MB
```

## Status and roadmap

**0.4.0 preview.** Not independently audited. Windows is tested. **Linux builds but has not been run yet.**
Windows Hello and FIDO2 enrolment/verification against **real** authenticators has not been run yet: the verifier is
tested with real signatures from software authenticators, and the native API binding is tested, but no fingerprint or
key has been touched. See [docs/HANDOFF.md](docs/HANDOFF.md).

Next:

- **Linux verification** (sessions in `$XDG_RUNTIME_DIR`, file modes, `peek` window via terminal emulators, clipboard tools).
- **Hands-on verification** of Windows Hello, FIDO2 keys and the approval pop-up on real hardware.
- **PTY passthrough** for `run`, so interactive programs work.
- Unlock with a security key (FIDO2 hmac-secret / PRF) instead of the password. Linux kernel keyring for sessions.
- Native AOT builds, signed releases, `winget` / `apt` packages.
- Team vaults, only after an independent security review.
