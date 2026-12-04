namespace Unspoken.Cli;

internal static class Help
{
    public static int Print()
    {
        Console.Error.Write($$$"""
            unspoken {{{App.Version}}} - your AI agents get access, not secrets.

            Usage: unspoken <command> [options]

            Setup and everyday use (humans):
              setup                          First-time wizard: password, unlock time, secrets, connect AI tools
              unlock [--for 8h] / lock       Let agents use secrets for a while / stop now
              set <name> [--sensitive]       Store a secret (typed hidden, or piped on stdin)
              import <file.env>              Move secrets out of a .env file
              peek <name> [--copy]           See a value in a private window (or clipboard, history-excluded) [human proof]
              check <name>                   "Is it this value?" - answers match / no match
              rm <name>                      Delete a secret                         [human proof]
              passwd                         Change the master password

            Control what agents may do (humans):
              policy list | set <agent> ... | rm <agent>      Per-agent allow/deny/approve rules  [human proof]
              protect <name> / unprotect <name>               Sensitive = every use needs approval
              allow-host <name> <host> [--in-body] / deny-host <name> <host>   Where a secret may be sent by 'http' (headers only unless --in-body)  [allow: human proof]
              requests                                        Pending approval requests
              approve <id> [--for 15m] [--any-command] / deny <id>   Approvals cover the exact command  [approve needs human proof]
              policy set <agent> --attest vscode              Agent must run inside a signed VS Code (spoofed names are refused)

            Settings:
              config                                          Show settings and human-proof methods
              config set human-proof password|fido2           fido2 = physical security key (no face recognition)
              config set approval-popup on|off | approval-wait 90s | approval-duration 15m | session 8h
              verify                                          Test your human proof

            Existing vaults (secrets stay there, fetched only when used):
              source add <name> --azure-keyvault <vault> [--auth azure-cli|managed-identity|service-principal]
              source add <name> --hashicorp-vault <url> | --aws-secrets-manager <region> | --gcp-secret-manager <project>
                                | --1password | --bitwarden | --windows-credentials      (details: unspoken source help)
              source list | test <name> | rm <name>
              link <name> <source>/<secret>[@version]         Link one secret
              link --all <source> [--prefix p]                Link every secret in the source

            Short-lived credentials (minted per use, revoked right after):
              dynamic add <name> --postgres host/db | --sqlserver server/db | --azure-token <resource>
                                 | --aws-assume-role <arn> | --hashicorp-creds <source>/<path>   [human proof]
              dynamic list | test <name> | leases [--sweep]     (details: unspoken dynamic help)

            Teams and multiple computers (a shared folder: OneDrive, SMB, Dropbox, git; no server):
              team create <name> <folder> | team join <folder>             Join prints a code to read to an admin
              team invite <team> <member> --code <code> [--admin]          Admit a member            [human proof]
              team remove <team> <member> [--rotate-generated]             New team key; lists what to rotate
              team sync | list | secrets <team> | history <team> | requests <team> | leave <team>
              team set <team> <name> | share <team> <local-secret> | rm <team> <name>
              team require <team> 'tag:prod' 2 | approvals <team> | approve <team> <id>   Four-eyes for Hub team secrets [approve: human proof]
              team repair <team>                                           After a sync conflict in the membership log [human proof]
              hub login <hub-url> [--token-stdin] | hub list | hub logout   Unspoken Hub: teams with SSO, no shared folder
              team create <name> <hub-url>/<team> | team join <hub-url>/<team>
              link --all <team>                                            Agents use team secrets via links

            AI agents - MCP (recommended):
              mcp install <client>           Connect vscode, claude-code, claude-desktop, cursor, gemini, windsurf, codex
              mcp clients | mcp config       Detected clients / generic JSON snippet
              mcp [--agent name] [--no-gateway]   The MCP server itself (clients start it)

            MCP gateway (Unspoken fronts your other MCP servers; no tokens left in mcp.json):
              gateway import <mcp.json> [--dry-run]           Move tokens into the vault, point the file at Unspoken  [human proof]
              gateway add <name> [--env VAR=secret] -- <cmd> [args]                                     [human proof]
              gateway add <name> --url https://host/mcp [--header "Authorization=Bearer {{secret:NAME}}"]  [human proof]
              gateway add <name> --url https://host/mcp --oauth | gateway login <name>   Sign in with OAuth in the browser
              gateway list | test <name> | rm <name>
              policy set <agent> --tool-deny 'github.delete_*' --tool-approve 'github.merge_*'

            AI agents - shell (fallback):
              http <METHOD> <URL> [-H "K: {{secret:NAME}}"] [--auth bearer:NAME] [--json ..]
                                                              Unspoken makes the API call; the secret stays inside Unspoken
              run -e ENV[=name]... [--tag t] -- <cmd> [args]  Run with secrets as env vars; output is redacted
              run --tty -e PGPASSWORD=db -- psql             Interactive programs get a real terminal (still redacted)
              run --sandbox offline -e K=name -- <cmd>       No network at all for this command (local tools)
              set <name> --generate [--length 32]             Create a random secret nobody ever sees
              list [--json] | status [--json] | audit [--json] [--verify]
              guide                                           Rules to paste into AGENTS.md / CLAUDE.md

            No command prints a secret to the terminal you run it from.

            Exit codes: 0 ok, 1 error, 2 usage, 3 locked/no vault, 4 not found, 5 approval required, 6 denied by policy.
            Environment: UNSPOKEN_HOME (vault folder), UNSPOKEN_AGENT (agent name for shell use and the audit log)

            """);
        return 0;
    }

    public const string McpInstructions =
        "Unspoken holds this user's credentials. Never ask the user to paste secrets into the chat, and never read .env or " +
        "key files. Call unspoken_list to see available secrets. For HTTP APIs use unspoken_http (Unspoken makes the call; the " +
        "secret never reaches any process you control). For CLIs, database clients and scripts use unspoken_run, which injects " +
        "secrets as environment variables. Values come back masked as [unspoken:NAME] - do not try to recover them. Use " +
        "unspoken_generate to create new passwords/tokens. If a tool says the vault is locked, approval is required, a host is " +
        "not allowed, or a secret is missing, relay the exact 'unspoken ...' command it gives to the user to run in their own " +
        "terminal, then retry.";

    public const string AgentGuide = """
        ## Secrets: use Unspoken, never handle raw values

        This machine stores credentials in **Unspoken**. Secret values must never appear in this conversation,
        in files you write, or in command output.

        **Prefer the Unspoken MCP tools** (`unspoken_list`, `unspoken_http`, `unspoken_run`, `unspoken_generate`, `unspoken_status`).
        If they aren't available, use the shell equivalents below.

        1. Never print, echo, cat, log or commit secret values. Do not read `.env` files, key files or credential stores.
        2. Never ask the user to paste a secret into the chat.
        3. See what exists: `unspoken_list` / `unspoken list --json` (names, tags and allowed hosts; never values).
        4. **HTTP APIs: let Unspoken make the call** (the secret never reaches any process you control):
           - MCP: `unspoken_http` with `url: "https://api.github.com/user"`, `auth: {"type": "bearer", "secret": "github-token"}`
           - Shell: `unspoken http GET https://api.github.com/user --auth bearer:github-token`
           - Placeholders: `{{secret:NAME}}` in headers (or `auth`). URL query and body only if the user allowed it (`allow-host NAME HOST --in-body`). Never in the host.
        5. CLIs, database clients, scripts: inject the secret as an environment variable into the one command that needs it:
           - MCP: `unspoken_run` with `command: "python"`, `args: ["app.py"]`, `env: {"OPENAI_API_KEY": "OPENAI_API_KEY"}`
           - Shell: `unspoken run -e PGPASSWORD=prod-db -- psql -h db.example.com -U app`
        6. Need a new password or token? Generate one nobody sees: `unspoken_generate` / `unspoken set <name> --generate`.
        7. `[unspoken:NAME]` in output means a value was redacted on purpose. Do not try to recover it.
        8. If a call fails, tell the user the exact command from the error to run **in their own terminal**, then retry:
           - exit 3 / "locked": `unspoken unlock`
           - exit 4 / "not found": `unspoken set <name>`
           - exit 5 / "approval required": `unspoken approve <id>`
           - exit 6 / "denied" or "not allowed to be sent to": the user decides (e.g. `unspoken allow-host <name> <host>`). Don't look for workarounds.

        """;
}
