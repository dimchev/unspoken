# Security policy

Unspoken exists to keep secrets away from AI agents, so security reports get top priority.

## Reporting a vulnerability

**Do not open a public issue.** Report privately via either:

- GitHub: **Security → Report a vulnerability** on this repository (private advisory), or
- e-mail: `SECURITY-CONTACT-TBD` <!-- TODO: set a real address before publishing -->

Please include the version (`unspoken version`), OS, what you did, what happened, and what you expected. A proof of
concept helps, but use dummy secrets only.

What to expect:

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| First assessment (accepted / need more info / not a vulnerability) | within 10 working days |
| Fix for critical/high issues | as fast as possible, normally within 30 days |
| Public advisory + credit (if you want it) | when a fixed release is available |

## Supported versions

Unspoken is in preview. Only the **latest release** gets security fixes.

## Scope

In scope: the `unspoken` CLI and MCP server, the vault format and crypto, redaction, policies and approvals, the HTTP
broker, the MCP gateway, team vaults, vault-source and dynamic-secret clients, and the `unspoken-hub` server.

Especially interesting: any way for an **agent** (something that only controls the MCP tools or a shell where it runs
`unspoken` commands) to obtain a secret value, bypass an approval or policy, or loosen security without human proof.

Out of scope (documented limits, see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)):

- Malicious code running as the same OS user while the vault is unlocked (Unspoken is not a sandbox).
- A child process you allowed to receive a secret deliberately sending it elsewhere (use the HTTP broker instead).
- Attacks that need administrator/root access or physical access to an unlocked machine.
- Denial of service against your own local vault.

## Safe harbor

We will not take legal action against good-faith research that follows this policy: test only on your own
installation and accounts, use dummy secrets, do not access other people's data, do not degrade other people's service,
and give us reasonable time to fix before disclosure.
