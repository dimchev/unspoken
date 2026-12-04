using System.Security.Cryptography;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>First-run wizard: plain questions with safe defaults, so non-experts can finish in about a minute.</summary>
internal static class Wizard
{
    public static int Run(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--session"], ["--password-stdin", "--yes", "--no-popup"]);
        var paths = ctx.Paths;
        if (SecretVault.Exists(paths))
        {
            Terminal.Info($"Unspoken is already set up ({paths.DataDir}).");
            Terminal.Info("Use 'unspoken unlock', 'unspoken status' or 'unspoken help'.");
            return 0;
        }

        var automated = a.Has("--password-stdin");
        if (!automated)
        {
            Terminal.RequireInteractive("Setup");
        }

        Terminal.Info();
        Terminal.Info("  Unspoken - your AI agents get access, not secrets.");
        Terminal.Info();
        Terminal.Info($"  Vault folder:   {paths.DataDir}");
        Terminal.Info($"  Unlock storage: {paths.SessionProtection}");
        Terminal.Info();
        if (Host.Current.IsRemote && Service.RootEquivalence.ForServicePeer() is { Reasons.Length: > 0 } peer)
        {
            Terminal.Warn(Service.RootEquivalence.Explain(peer.User, peer.Reasons));
            Terminal.Info();
        }

        char[] password;
        if (automated)
        {
            password = Terminal.ReadLineFromStdin("the master password");
            if (password.Length < Terminal.MinPasswordLength)
            {
                Array.Clear(password);
                throw new UnspokenException($"Master password must be at least {Terminal.MinPasswordLength} characters.", ExitCode.Usage);
            }
        }
        else
        {
            Terminal.Info("Step 1 of 6 - Master password");
            Terminal.Info("  You type it when you unlock. Agents never see it.");
            Terminal.Info("  Tip: a few random words, e.g. 'purple-tractor-sings-at-dawn'.");
            Terminal.Info("  There is NO recovery. Forget it and the secrets are gone.");
            password = Terminal.ReadNewPassword();
            Terminal.Info();
        }

        TimeSpan session;
        if (a.Get("--session") is { } s)
        {
            session = Duration.Parse(s);
        }
        else if (automated)
        {
            session = TimeSpan.FromHours(8);
        }
        else
        {
            var choice = Terminal.Choose("Step 2 of 6 - After you unlock, how long may agents use secrets?",
            [
                "1 hour   (most cautious)",
                "8 hours  (a workday - recommended)",
                "24 hours",
                "Custom",
            ], defaultIndex: 1);
            session = choice switch
            {
                0 => TimeSpan.FromHours(1),
                1 => TimeSpan.FromHours(8),
                2 => TimeSpan.FromHours(24),
                _ => Duration.Parse(Terminal.Ask("  Duration (e.g. 30m, 4h, 2d)", "8h")),
            };
            Terminal.Info();
        }

        var popup = !a.Has("--no-popup");
        if (!automated)
        {
            Terminal.Info("Step 3 of 6 - Approvals");
            Terminal.Info("  Secrets you mark 'sensitive' need your OK every time an agent wants them.");
            popup = Terminal.Confirm("  Pop up an approval window right away (the agent waits for your answer)?", defaultYes: true);
            Terminal.Info();
        }

        Terminal.Info("Creating your vault...");
        byte[] dek;
        try
        {
            dek = SecretVault.Create(paths, password);
        }
        finally
        {
            Array.Clear(password);
        }

        using (var vault = SecretVault.Open(paths, dek, writable: true))
        {
            ctx.Audit.SyncKey(vault);
            vault.Save();
        }

        try
        {
            ConfigStore.Save(paths, new UnspokenConfig { SessionMinutes = (int)session.TotalMinutes, ApprovalPopup = popup });
            ctx.Audit.Record("setup", ok: true, detail: $"session={Duration.Format(session)}");

            if (!automated)
            {
                Terminal.Info();
                ChooseHumanProof(ctx, dek);
                Terminal.Info();
                Terminal.Info("Step 5 of 6 - Your secrets (you can also do this later)");
                var where = Terminal.Choose("  Where do your secrets come from?",
                [
                    "I'll type or paste them here (API keys, passwords)",
                    "A team folder shared with colleagues or my other computers (OneDrive, SMB, Dropbox, git)",
                    "A vault we already use (Azure Key Vault, HashiCorp, AWS, GCP, 1Password, Bitwarden)",
                    "Skip for now",
                ], 0);
                switch (where)
                {
                    case 0:
                        AddSecretsInteractively(ctx, dek);
                        break;
                    case 1:
                        SetUpTeam(ctx, dek);
                        break;
                    case 2:
                        ShowSourceCommands();
                        break;
                }

                Terminal.Info();
                ConnectAiTools();
            }

            var unlockNow = automated ? a.Has("--yes") : Terminal.Confirm("Unlock now so your agents can start working?", defaultYes: true);
            if (unlockNow)
            {
                var until = DateTimeOffset.Now + session;
                ctx.Session.Save(dek, until);
                ctx.Audit.Record("unlock", ok: true, detail: $"for={Duration.Format(session)}");
                Terminal.Info($"Unlocked until {until:yyyy-MM-dd HH:mm}.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        Terminal.Info();
        Terminal.Info("All set. Next steps:");
        Terminal.Info("  Add a secret:        unspoken set OPENAI_API_KEY      (value is typed hidden)");
        Terminal.Info("  Import a .env file:  unspoken import .env             (then delete the .env)");
        Terminal.Info("  Teach your agent:    unspoken guide >> AGENTS.md      (or CLAUDE.md / .github/copilot-instructions.md)");
        Terminal.Info("  How agents use it:   unspoken run -e OPENAI_API_KEY -- python app.py");
        return 0;
    }

    private static void ChooseHumanProof(Context ctx, byte[] dek)
    {
        var methods = Presence.Methods().Where(m => m.Available).ToList();
        Terminal.Info("Step 4 of 6 - How do you prove it's really you (not an agent)?");
        Terminal.Info("  Needed to approve requests, view, replace or delete secrets, and change policies.");
        if (methods.Count == 1)
        {
            Terminal.Info("  Only the master password is available on this machine.");
            return;
        }

        var preferred = methods.FindIndex(m => m.Method == HumanProofSettings.Fido2);
        var choice = Terminal.Choose("", methods.Select(m => m.Title).ToArray(), defaultIndex: Math.Max(0, preferred));
        var method = methods[choice].Method;
        if (method == HumanProofSettings.Password)
        {
            return;
        }

        try
        {
            var settings = Presence.Enroll(method);
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            vault.SetHumanProof(settings);
            vault.Save();
            ctx.Audit.Record("human-proof", ok: true, detail: method);
            Terminal.Info($"  Done. The master password still works as a fallback.");
        }
        catch (UnspokenException ex)
        {
            Terminal.Warn($"{ex.Message} Keeping the master password; try again later with 'unspoken config set human-proof {method}'.");
        }
    }

    private static void ConnectAiTools()
    {
        Terminal.Info("Step 6 of 6 - Connect your AI tools (MCP - recommended)");
        Terminal.Info("  Agents then get 'unspoken_run' and friends as built-in tools instead of shell commands.");
        if (Host.Current.IsRemote)
        {
            Terminal.Info("  Hardened mode: connect them from your own account with: unspoken mcp install <client>  (see: unspoken mcp clients)");
            return;
        }

        var detected = McpInstaller.Clients().Where(McpInstaller.IsDetected).ToList();
        if (detected.Count == 0)
        {
            Terminal.Info("  No supported AI tools detected. Later: unspoken mcp install <client>  (see: unspoken mcp clients)");
            return;
        }

        var command = McpInstaller.ServerCommand();
        var home = Environment.GetEnvironmentVariable("UNSPOKEN_HOME");
        foreach (var client in detected)
        {
            if (!Terminal.Confirm($"  Connect {client.Title}?", defaultYes: true))
            {
                continue;
            }

            try
            {
                var path = McpInstaller.Install(client, workspace: false, Directory.GetCurrentDirectory(), null, command, home);
                Terminal.Info($"    -> {path} (agent name '{client.Agent}')");
            }
            catch (Exception ex) when (ex is UnspokenException or IOException or UnauthorizedAccessException)
            {
                Terminal.Warn($"    Couldn't configure {client.Title}: {ex.Message}");
            }
        }

        Terminal.Info("  Restart those tools to load the MCP server.");
    }

    private static void SetUpTeam(Context ctx, byte[] dek)
    {
        if (Host.Current.IsRemote)
        {
            Terminal.Info("  Hardened mode supports Unspoken Hub teams only (the service can't read your folders): unspoken team join https://<hub>/...");
            return;
        }

        var folder = Terminal.Ask("  Path of the shared folder (as seen on this computer)");
        if (folder.Length == 0)
        {
            return;
        }

        try
        {
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            var hasTeam = Directory.Exists(Path.Combine(folder, "log")) && Directory.EnumerateFiles(Path.Combine(folder, "log"), "*.json").Any();
            if (hasTeam)
            {
                var join = TeamVault.Join(vault, folder, memberName: Terminal.Ask("  Your name in the team", Environment.UserName));
                vault.Save();
                ctx.Audit.Record("team", ok: true, detail: $"join {join.Team} member={join.MemberId}");
                Terminal.Info($"  Asked to join '{join.Team}'. Read this code to a team admin (call, in person): {join.Code}");
                Terminal.Info($"  After they confirm: unspoken team sync, then unspoken link --all {join.Team}");
            }
            else
            {
                var name = Terminal.Ask("  Short name for the new team", "team");
                var info = TeamVault.CreateTeam(vault, name, folder, Terminal.Ask("  Your name in the team", Environment.UserName));
                vault.Save();
                ctx.Audit.Record("team", ok: true, detail: $"create {info.Name} {info.Folder}");
                Terminal.Info($"  Created team '{info.Name}'. Add secrets: unspoken team set {info.Name} <name>; others join with: unspoken team join <folder>");
            }
        }
        catch (UnspokenException ex)
        {
            Terminal.Warn(ex.Message);
        }
    }

    private static void ShowSourceCommands()
    {
        Terminal.Info("  Add it as a source after setup (secrets stay there; Unspoken fetches them only when used):");
        Terminal.Info("    unspoken source add kv  --azure-keyvault <vault> --auth service-principal --tenant .. --client-id .. --client-secret-from <s>");
        Terminal.Info("    unspoken source add hv  --hashicorp-vault https://vault:8200 --token-from <s>");
        Terminal.Info("    unspoken source add aws --aws-secrets-manager <region> --access-key-id AKIA.. --secret-key-from <s>");
        Terminal.Info("    unspoken source add gcp --gcp-secret-manager <project> --key-from <service-account-key secret>");
        Terminal.Info("    unspoken source add op  --1password --vault <vault> --token-from <service-account token>");
        Terminal.Info("    unspoken source add bw  --bitwarden --token-from <machine-account token>");
        Terminal.Info("  Store the credential first with 'unspoken set <s> --sensitive', then: unspoken link --all <source>");
    }

    private static void AddSecretsInteractively(Context ctx, byte[] dek)
    {
        do
        {
            var name = Terminal.Ask("  Name (letters, digits, _ . -), e.g. OPENAI_API_KEY");
            try
            {
                SecretName.Validate(name);
                var typed = Terminal.ReadSecret($"  Value for '{name}' (hidden, paste is fine): ");
                var value = new string(typed);
                Array.Clear(typed);

                using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
                var sensitive = Terminal.Confirm("  Production or high-impact? Then agents must ask you before each use", defaultYes: false);
                vault.Set(name, value, sensitive: sensitive);
                vault.Save();
                ctx.Audit.Record("set", ok: true, secret: name, detail: "provided");
                Terminal.Info($"  Stored '{name}'.");
            }
            catch (UnspokenException ex) when (ex.Code == ExitCode.Usage)
            {
                Terminal.Warn(ex.Message);
            }
        }
        while (Terminal.Confirm("  Add another?", defaultYes: false));
    }
}
