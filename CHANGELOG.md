# Changelog

All notable changes. Versions are previews; nothing has been published yet.

## 0.17.0 (unreleased) - hardened mode (Linux)

- **`sudo unspoken service install`:** the vault and unlocked session move into a systemd service running as its own
  account (`unspoken`), so agents running as you can no longer read the session key or the vault (attacker A3). Every
  `unspoken` command becomes a client of `/run/unspoken/unspoken.sock`; the kernel-reported peer uid picks the vault.
  Programs from `run`, gateway MCP servers and `run --tty` still run as you. `service status|install|uninstall|unit`.
- The client is root-owned, non-dumpable, and reads its settings only from `/etc/unspoken/service.json`. Terminal input
  goes over the socket in raw mode; passwords are never echoed.
- Install moves your existing portable vault in, and uninstall moves every vault back. Both run as the user (setpriv),
  never as root on files in a home folder, and copy regular files only.
- Master-password guesses are throttled in hardened mode: one at a time per vault, five free, then 2 s doubling up to
  15 minutes. After 3 or more wrong guesses, the next successful unlock tells you, in case it wasn't you.
- Re-running `service install` (an update) keeps the service's vault and no longer claims an old vault was left in
  your home when there is none.
- `config set session|approval-duration` to a longer value now needs human proof (shorter values don't).
- **Root-equivalence check:** hardened mode can't protect a user who can become root without a password. `service
  install` refuses for members of `docker`, `lxd`, `incus-admin`, `libvirt`, `disk` or users with `NOPASSWD` sudo unless
  `--accept-root-equivalent`; `unspoken status`, `service status` and `setup` report "NOT effective" and how to fix it.
- Hardened-mode limits: Linux with systemd only; shared-folder teams off (Hub teams work); CLI-login sources don't see
  your `az`/`gcloud`/`aws`/`op` logins; attestation fails closed. FIDO2 is recommended over a typed password.
- Internals: `IHost` (terminal, windows, clipboard, files, tools) and `ChildProcesses.Start` abstract everything that
  must happen on the user's side.

## 0.16.0 (unreleased) - security review fixes

- **New data key on every unlock:** `unlock` and `passwd` re-encrypt the vault under a fresh random key. A session key
  copied out of an earlier session (session file, memory) can no longer decrypt the vault after the next unlock.
- **HTTP broker: secrets go in headers by default.** Placeholders in the URL (path, query) or body need the secret's
  opt-in, `allow-host NAME HOST --in-body` (human proof); undo with `deny-host NAME --in-body`. Stops "post the token
  into a public gist/issue/channel on the allowed host". **Breaking:** existing body/query uses need the opt-in.
- HTTP approvals are bound to method, URL, headers and body (were: method and URL), and the prompt shows them.
- Approval prompts show the full command and its folder (was: cut at 300 characters, folder not shown). Commands over
  4,000 characters can't be approved, only denied. Bidi control characters are neutralised as well.
- Redaction also masks Base64/Base64url at any byte offset (e.g. inside `Basic base64(user:token)`), hex, and
  JSON-escaped forms.
- `policy set` / `policy list` warn that agent names without `--attest` are self-declared.
- README and threat model state plainly that a prompt-injected agent with shell access counts as same-user code (A3).

## 0.15.0 (unreleased) - launch readiness (M10)

- Business model (open core): the CLI stays free (Apache-2.0); the Hub is the paid tier (hosted SaaS subscription, or a
  self-hosted Enterprise licence).
- **Team approval rules are now a Hub feature:** `team require` refuses shared-folder teams. Shared-folder teams keep
  create / join / invite / share / remove.
- **The Hub enforces team approvals server-side:** protected secret files (`gate.json`, opaque file ids) are released
  to a member only after enough Hub approvers voted for their request; `unspoken-hub team approver add|rm`. A patched
  client can no longer skip approvals. The Hub verifies requests and votes against the signed membership log (votes must
  be signed by a current team admin for exactly that request).
- Hosted Hub: `serve --multi-tenant` (one isolated organization per tenant at `/t/<tenant>/`), `tenant add|set|list` with
  plans and limits (teams, devices, storage). Clients accept `https://hub/t/<org>/<team>`.
- `team secrets` counts protected secrets the Hub withholds until approved; `unspoken-hub team approver list`.
- Hosted Hub: organization admin API (`/v1/admin`: teams, approvers, devices, SSO), Stripe billing webhooks (sign-up creates
  the organization; unpaid or cancelled subscriptions make it read-only), running storage-usage counter.
- Hub Business tier: compliance report (`/v1/admin/report`) and SIEM export to Splunk or Microsoft Sentinel
  (`/v1/admin/siem`). Hub operations: `/healthz`, rate limiting, `backup` / `restore`.
- Hub: sign-up endpoint creating Stripe Checkout sessions with a trial, monthly audit files, SIEM connect-time address check.
- Web app: a separate React + TypeScript SPA (`unspoken-hub/web`) for the website (landing, pricing, sign-up) and the
  organization admin console; the Hub no longer serves HTML (API only, CORS allow-list).
- Organization agent-policy baseline: admins publish it on the Hub; devices fetch it (`hub login`, `unlock`,
  `unspoken hub policy`) and apply it as extra restrictions only. Hub: seat counting reported to Stripe, public sign-up
  page, audit search, approval-rule overview, SIEM and policy forms in the admin page.
- License: Apache-2.0 for the client (`unspoken`, Core, Sources, tests); proprietary license for the Hub
  (separate private repository, draft licence). `NOTICE`, author/copyright metadata in every assembly.
- **The Hub server moved to a private repository** (`unspoken-hub`); this repository is fully Apache-2.0. Team-approval
  logic is still tested here against a stand-in store; end-to-end Hub tests run in the private repo.
- Release tooling: `build/release.ps1` (trimmed single-file builds for 6 platforms, Authenticode / Developer ID signing
  + notarization hooks, archives, `SHA256SUMS.txt`, CycloneDX SBOM, rendered winget / Homebrew manifests, `.deb`).
- Hub container image (chiseled, non-root; in the Hub repo).
- GitHub Actions: CI on Windows / Linux / macOS, tag-triggered draft releases, docs site (mkdocs).
- `SECURITY.md` (reporting policy) and `docs/SECURITY-REVIEW.md` (external review packet).
- Pricing: free hosted **Starter** plan (3 people, 1 team, 5 devices; no SSO or approvals; created instantly with an
  owner device token, 3 sign-ups per IP and hour); Team €9 / €7 yearly and Business €18 / €15 yearly per active
  person; **devices (AI agents, CI, servers) no longer count as seats**; 30-day trial without a card (Stripe cancels at
  the end unless a payment method was added); monthly and annual Stripe prices; Starter -> paid upgrade via a Checkout
  bound to the organization. Web: billing toggle, Starter card, free sign-up flow, upgrade banner in the console.
- Console Settings: single sign-on form, admins (add / remove), "Manage billing" (Stripe portal), data export, delete
  organization (type its name). Draft privacy / terms / imprint pages, Open Graph tags, `robots.txt`. Free
  organizations unused for 12 months are deleted by the retention sweep.
- Fuzz tests (seeded, reproducible): redactor chunking, CBOR / COSE / authenticator data, MCP JSON-RPC, `.env`, config
  and audit files; Hub: admin, sign-up, Stripe and team-file inputs. Fixes from it: oversized CBOR lengths and integers
  and off-curve EC keys now fail as format errors (assertions are refused instead of throwing); a tampered audit line
  with a null field is reported by `audit verify` instead of crashing it; invalid UTF-16 in an MCP message is a parse
  error; the Hub answers 400 (not 500) to JSON nulls, nulls inside lists and non-object bodies.
- MCP gateway: **remote servers** over Streamable HTTP (`gateway add <name> --url https://... --header "Authorization=Bearer
  {{secret:NAME}}"`; `gateway import` now moves header tokens of `"type": "http"` entries into the vault). https only,
  no secrets in URLs, redirects never followed, sessions ended on exit, responses masked and size-capped.
- Gateway **OAuth sign-in** for remote servers (`gateway add --url .. --oauth`, `gateway login <name>`): MCP
  authorization discovery, dynamic client registration, PKCE in the browser, tokens in the vault, automatic refresh.
- Gateway: legacy **HTTP+SSE** remote servers (`gateway add --url .. --sse`; imported from `"type": "sse"`).
- Hub: `backup --dir <folder> --keep N` (rotating scheduled backups), `backup verify` (restore test), retries on
  transient Windows file locks; Azure Container Apps hosting template. CI actions pinned to commit SHAs; Dependabot.
- **Child sandboxing:** commands holding secrets get an egress proxy by default that only reaches the secrets' bound
  hosts (`allow-host`); `run --sandbox offline` / `config set sandbox offline` removes network access (Windows
  AppContainer, Linux `unshare --net`, macOS `sandbox-exec`). Stored in the vault; loosening needs human proof; commands
  and the MCP `unspoken_run` tool can only tighten it. **Behaviour change:** HTTPS from `run` children to hosts the
  injected secrets aren't bound to is now blocked (for tools that use HTTPS_PROXY); bind them or `config set sandbox none`.
  `run --tty` works in both modes (Windows: ConPTY inside the AppContainer).
- Fix: `run --tty` on Windows could end the child with 0xC000013A after its input ended (pseudo-console input
  handle was finalized early).

## 0.14.0 - Unspoken Hub (M9)

- `unspoken-hub`: self-hosted, zero-knowledge store for team vaults; OIDC (Entra ID) and device-token auth; per-team
  access; access audit with `/v1/audit`; Teams / Slack webhooks.
- `unspoken hub login|list|logout` (device code flow); `team create|join https://hub/team`.

## 0.13.0 - interactive programs (M8)

- `run --tty` (ConPTY on Windows, `script` on Linux / macOS); every child joins a kill-on-close job on Windows.

## 0.12.0 - stronger identity and approvals (M7)

- Approvals bound to the exact command (argv + cwd) or HTTP request template.
- Agent attestation (`policy set --attest`): parent process chain and code signature.
- Encrypted audit fields (ECIES P-256); readable only when unlocked.

## 0.11.0 - short-lived credentials (M6)

- Dynamic secrets minted per use and revoked afterwards: PostgreSQL, SQL Server, Azure tokens, AWS STS, HashiCorp Vault.
  Leases, sweep of expired leases.

## 0.10.0 - more vaults, team approvals (M4, M5)

- Sources: HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, 1Password, Bitwarden Secrets Manager, Windows
  Credential Manager.
- Team approval rules (`team require`), signed admin votes; signed deletions, `team repair`.

## 0.9.0 - team vault in a shared folder (M5)

- Per-device keys, signed membership log, team key per epoch, signed encrypted secret files, join codes.

## 0.8.0 - MCP gateway (M3)

- Unspoken in front of other MCP servers: tokens move into the vault, per-tool allow / deny / approve, masked responses.

## 0.7.0 - HTTP broker (M2)

- `unspoken http` / MCP `unspoken_http`: secrets bound to hosts, https only, no redirects, masked responses.

## 0.6.0 - macOS

- Keychain session, Terminal.app private window, concealed pasteboard, libfido2.

## 0.5.0 and earlier

- Local encrypted vault, unlock sessions, `run` with injection and redaction, MCP server and installer, policies and
  approval pop-up, human proof (password / FIDO2), `peek`, Azure Key Vault source.
