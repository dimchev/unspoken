using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Unspoken.Core;

namespace Unspoken.Cli;

internal static class Commands
{
    private static readonly TimeSpan StdinTimeout = TimeSpan.FromSeconds(5);

    public static int Unlock(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--for"], ["--password-stdin"]);
        ctx.RequireVault();
        var duration = a.Get("--for") is { } f
            ? Duration.Parse(f)
            : TimeSpan.FromMinutes(ConfigStore.Load(ctx.Paths).SessionMinutes);

        var password = a.Has("--password-stdin")
            ? Terminal.ReadLineFromStdin("the master password")
            : Terminal.ReadSecret("Master password: ");

        byte[] dek;
        try
        {
            Terminal.Info("Unlocking...");
            // A fresh data key per unlock: a key copied out of an earlier session stops working from here on.
            dek = SecretVault.UnwrapAndRotateKey(ctx.Paths, password);
        }
        catch (UnspokenException)
        {
            ctx.Audit.Record("unlock", ok: false, detail: "wrong password");
            Thread.Sleep(1000); // slow down guessing on top of PBKDF2
            throw;
        }
        finally
        {
            Array.Clear(password);
        }

        DateTimeOffset until;
        AuditKeyStatus auditKey;
        try
        {
            using (var vault = SecretVault.Open(ctx.Paths, dek, writable: true))
            {
                // Proves the key decrypts the payload before we persist a session; also keeps audit.pub honest.
                auditKey = ctx.Audit.SyncKey(vault);
                var problems = vault.Hubs.Count > 0 ? Sources.HubClient.RefreshPolicies(vault) : [];
                foreach (var problem in problems)
                {
                    Terminal.Warn($"Organization policy not refreshed: {problem}");
                }

                if (auditKey == AuditKeyStatus.Created || vault.Hubs.Count > 0)
                {
                    vault.Save();
                }
            }

            until = DateTimeOffset.Now + duration;
            ctx.Session.Save(dek, until);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        ctx.Audit.Record("unlock", ok: true, detail: $"for={Duration.Format(duration)}");
        if (auditKey == AuditKeyStatus.Replaced)
        {
            ctx.Audit.Record("audit-key", ok: false, detail: "audit.pub held a different key; restored");
            Terminal.Warn("The audit log's public key file had been replaced (by another program?). It's restored; entries written " +
                          "meanwhile may be unreadable. Check 'unspoken audit'.");
        }
        Terminal.Info($"Unlocked until {until:yyyy-MM-dd HH:mm} ({Duration.Format(duration)}). Agents can now use secrets.");
        Terminal.Info("Lock early any time with: unspoken lock");
        return 0;
    }

    public static int Lock(Context ctx, string[] rest)
    {
        ParsedArgs.Parse(rest, [], []);
        ctx.Session.Clear();
        if (SecretVault.Exists(ctx.Paths))
        {
            ctx.Audit.Record("lock", ok: true);
        }

        Terminal.Info("Locked. Agents can no longer use secrets until you run 'unspoken unlock'.");
        return 0;
    }

    public static int Status(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--json"]);
        var info = ctx.Broker.GetStatus(App.Version);
        if (a.Has("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(info, UnspokenJson.Default.StatusInfo));
        }
        else
        {
            Console.WriteLine($"Vault:    {(info.Initialized ? info.DataDir : "not set up (run 'unspoken setup')")}");
            Console.WriteLine($"State:    {(info.Unlocked ? $"UNLOCKED until {info.UnlockedUntil?.ToLocalTime():yyyy-MM-dd HH:mm}" : "locked")}");
            if (info.SecretCount is { } count)
            {
                Console.WriteLine($"Secrets:  {count}");
            }

            Console.WriteLine($"Session:  {info.SessionProtection}");
            if (Host.Current.IsRemote && Service.RootEquivalence.ForServicePeer() is { } peer)
            {
                Console.WriteLine(peer.Reasons.Length == 0
                    ? "Mode:     hardened (agents running as you can't read the vault or session)"
                    : $"Mode:     hardened, but NOT effective for '{peer.User}' ({Service.RootEquivalence.Short(peer.Reasons)}). See: unspoken service status");
            }
        }

        return info.Unlocked ? 0 : (int)ExitCode.Locked;
    }

    /// <summary>
    /// New secrets: allowed when the caller's policy permits creating (else master password).
    /// Replacing an existing secret always needs the master password.
    /// </summary>
    public static int Set(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--tag", "--desc", "--length", "--charset", "--allow-host"], ["--generate", "--force", "--sensitive"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(
                "Usage: unspoken set <name> [--generate [--length 32] [--charset alnum|symbols|hex]] [--tag t] [--desc text] [--sensitive]\n" +
                "                           [--allow-host api.example.com] [--force]\n" +
                "The value is typed hidden, piped on stdin, or generated - never passed as an argument.",
                ExitCode.Usage);
        }

        var name = SecretName.Validate(a.Positionals[0]);
        var allowHosts = a.GetAll("--allow-host").Select(HostPattern.Normalize).ToList();
        var agent = AgentName.FromEnvironment();
        bool exists;
        bool canCreate;
        using (var current = ctx.OpenVault(writable: false))
        {
            exists = current.Contains(name);
            canCreate = current.EffectivePolicy(agent).CanCreate;
        }

        if (exists && !a.Has("--force"))
        {
            throw new UnspokenException($"Secret '{name}' already exists. Add --force to replace it (needs the master password).", ExitCode.Usage);
        }

        // Binding hosts decides where a secret may be sent: always a human decision.
        byte[]? gateKey = exists || !canCreate || allowHosts.Count > 0
            ? HumanGate.Require(ctx, exists ? $"Replacing '{name}'"
                : allowHosts.Count > 0 ? $"Creating '{name}', allowed to be sent to {string.Join(", ", allowHosts)}"
                : $"Creating '{name}' (policy for '{agent}' forbids agents creating secrets)")
            : null;

        try
        {
            var (value, generated) = ReadValue(a, name);
            var tags = a.GetAll("--tag");
            using var vault = gateKey is null ? ctx.OpenVault(writable: true) : SecretVault.Open(ctx.Paths, gateKey, writable: true);
            vault.Set(name, value, tags.Count > 0 ? tags : null, a.Get("--desc"), generated, a.Has("--sensitive") ? true : null);
            foreach (var host in allowHosts)
            {
                vault.AllowHost(name, host);
            }

            vault.Save();
            ctx.Audit.Record("set", ok: true, secret: name, detail: (generated ? "generated" : "provided") + (exists ? " (replaced)" : "")
                + (allowHosts.Count > 0 ? $" hosts={string.Join("|", allowHosts)}" : ""));

            Terminal.Info(generated
                ? $"Stored '{name}' ({value.Length} random characters - nobody has seen it)."
                : $"Stored '{name}'.");
            if (a.Has("--sensitive"))
            {
                Terminal.Info("Marked sensitive: every agent use needs your approval ('unspoken approve <id>').");
            }

            Terminal.Info($"Use it: unspoken run -e {SecretName.ToEnvVar(name)}={name} -- <command>");
            if (allowHosts.Count > 0)
            {
                Terminal.Info($"   or: unspoken http GET https://{allowHosts[0].TrimStart('*', '.')}/... --auth bearer:{name}");
            }

            return 0;
        }
        finally
        {
            if (gateKey is not null)
            {
                CryptographicOperations.ZeroMemory(gateKey);
            }
        }
    }

    /// <summary>--generate [--length] [--charset], piped stdin, or typed hidden. Never an argument.</summary>
    internal static (string Value, bool Generated) ReadValue(ParsedArgs a, string name)
    {
        if (a.Has("--generate"))
        {
            var length = int.TryParse(a.Get("--length") ?? "32", NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : -1;
            return (SecretGenerator.Generate(length, a.Get("--charset") ?? "alnum"), true);
        }

        if (!Host.Current.StdinIsTerminal)
        {
            return (Terminal.ReadAllStdin(StdinTimeout), false);
        }

        var typed = Terminal.ReadSecret($"Value for '{name}' (hidden, paste is fine): ");
        try
        {
            return (new string(typed), false);
        }
        finally
        {
            Array.Clear(typed);
        }
    }

    public static int Import(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--prefix", "--tag", "--only"], ["--force", "--sensitive"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(
                "Usage: unspoken import <file.env> [--only KEY1,KEY2] [--prefix p] [--tag t] [--sensitive] [--force]", ExitCode.Usage);
        }

        var file = a.Positionals[0];
        if (!Host.Current.UserFileExists(file))
        {
            throw new UnspokenException($"File not found: {file}", ExitCode.NotFound);
        }

        var agent = AgentName.FromEnvironment();
        bool canCreate;
        using (var current = ctx.OpenVault(writable: false))
        {
            canCreate = current.EffectivePolicy(agent).CanCreate;
        }

        var only = a.GetAll("--only").ToHashSet(StringComparer.Ordinal);
        var prefix = a.Get("--prefix") ?? "";
        var tags = a.GetAll("--tag");
        var imported = new List<string>();
        var skipped = new List<string>();

        using var vault = a.Has("--force") || !canCreate
            ? HumanGate.Open(ctx, a.Has("--force") ? "Import with --force (may replace secrets)" : "Import (policy forbids creating)", writable: true)
            : ctx.OpenVault(writable: true);

        foreach (var (key, value) in DotEnv.Parse(Host.Current.ReadUserFile(file).ReplaceLineEndings("\n").Split('\n')))
        {
            if (only.Count > 0 && !only.Contains(key))
            {
                continue;
            }

            var name = prefix + key;
            try
            {
                SecretName.Validate(name);
            }
            catch (UnspokenException)
            {
                skipped.Add($"{key} (invalid name)");
                continue;
            }

            if (value.Length < SecretName.MinValueLength)
            {
                skipped.Add($"{key} (value shorter than {SecretName.MinValueLength} chars - probably not a secret)");
                continue;
            }

            if (vault.Contains(name) && !a.Has("--force"))
            {
                skipped.Add($"{key} (already exists; use --force)");
                continue;
            }

            vault.Set(name, value, tags.Count > 0 ? tags : null, sensitive: a.Has("--sensitive") ? true : null);
            imported.Add(name);
        }

        vault.Save();
        ctx.Audit.Record("import", ok: true, detail: $"{imported.Count} secrets from {Path.GetFileName(file)}");

        Terminal.Info($"Imported {imported.Count}: {string.Join(", ", imported)}");
        foreach (var s in skipped)
        {
            Terminal.Info($"  skipped {s}");
        }

        if (imported.Count > 0)
        {
            Terminal.Info($"Next: delete '{file}' (or move it out of the workspace) so agents can't read it.");
            Terminal.Info($"Agents then use: unspoken run -e {imported[0]} -- <command>");
        }

        return 0;
    }

    public static int List(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--tag"], ["--json"]);
        using var vault = ctx.OpenVault(writable: false);
        var items = vault.List(a.Get("--tag"));

        if (a.Has("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(items.ToList(), UnspokenJson.Default.ListSecretInfo));
            return 0;
        }

        if (items.Count == 0)
        {
            Terminal.Info("No secrets yet. Add one with: unspoken set <NAME>");
            return 0;
        }

        var width = Math.Max(4, items.Max(i => i.Name.Length));
        Console.WriteLine($"{"NAME".PadRight(width)}  {"UPDATED",-16}  TAGS");
        foreach (var i in items)
        {
            var flags = (i.Sensitive ? " [sensitive]" : "") + (i.Generated ? " (generated)" : "") + (i.LinkedTo is null ? "" : $" -> {i.LinkedTo}")
                        + (i.AllowedHosts is { Count: > 0 } hosts ? $" hosts: {string.Join(", ", hosts)}" : "");
            Console.WriteLine($"{i.Name.PadRight(width)}  {i.Updated.ToLocalTime():yyyy-MM-dd HH:mm}  {string.Join(",", i.Tags)}{flags}");
        }

        return 0;
    }

    public static int Remove(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken rm <name>   (needs the master password)", ExitCode.Usage);
        }

        var name = a.Positionals[0];
        using var vault = HumanGate.Open(ctx, $"Deleting '{name}'", writable: true);
        if (!vault.Remove(name))
        {
            throw new UnspokenException($"Secret '{name}' not found.", ExitCode.NotFound);
        }

        vault.Save();
        ctx.Audit.Record("rm", ok: true, secret: name);
        Terminal.Info($"Deleted '{name}'.");
        return 0;
    }

    public static async Task<int> RunAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--env", "--tag", "--timeout", "--sandbox"], ["--tty"], restStartsAtFirstPositional: true);
        if (a.Rest.Count == 0)
        {
            throw new UnspokenException(
                "Usage: unspoken run [-e ENV[=secret-name]]... [--tag t] [--timeout 10m] [--tty] [--sandbox proxy|offline] -- <command> [args...]",
                ExitCode.Usage);
        }

        if (a.Has("--tty") && (!Host.Current.StdinIsTerminal || !Host.Current.StdoutIsTerminal))
        {
            throw new UnspokenException("--tty is for interactive programs in a terminal; stdin and stdout must not be redirected.", ExitCode.Usage);
        }

        var bindings = a.GetAll("--env").Select(spec =>
        {
            var eq = spec.IndexOf('=', StringComparison.Ordinal);
            return eq < 0 ? new EnvBinding(spec, spec) : new EnvBinding(spec[..eq], spec[(eq + 1)..]);
        }).ToList();

        var prepared = await ApprovalFlow.PrepareAsync(ctx.Broker, AgentName.FromEnvironment(), bindings, a.GetAll("--tag"),
            Path.GetFileName(a.Rest[0]), argv: a.Rest, cwd: Host.Current.CurrentDirectory).ConfigureAwait(false);

        Console.CancelKeyPress += (_, e) => e.Cancel = true; // the child receives Ctrl+C itself
        RunResult result;
        try
        {
            var mode = Sandbox.Effective(Sandbox.Parse(prepared.Sandbox), a.Get("--sandbox"));
            var timeout = a.Get("--timeout") is { } t ? Duration.Parse(t) : (TimeSpan?)null;
            if (a.Has("--tty"))
            {
                await using var proxy = Sandbox.StartProxy(mode, prepared);
                var env = new Dictionary<string, string>(prepared.Environment, StringComparer.Ordinal);
                foreach (var (key, value) in proxy?.Environment() ?? new Dictionary<string, string>())
                {
                    env[key] = value;
                }

                result = await PtyRunner.RunAsync(a.Rest[0], a.Rest.Skip(1).ToList(), env, prepared.Redactions, Console.Out, input: null, timeout,
                    offline: mode == SandboxMode.Offline).ConfigureAwait(false);
                if (proxy is not null)
                {
                    Sandbox.ReportRefused(proxy, prepared, Console.Error);
                }
            }
            else
            {
                result = await Sandbox.RunAsync(mode, a.Rest[0], a.Rest.Skip(1).ToList(), prepared, Console.Out, Console.Error,
                    new RunOptions { Timeout = timeout, Started = ChildJob.Assign }).ConfigureAwait(false);
            }
        }
        finally
        {
            ctx.Broker.Release(prepared);
        }

        if (result.TimedOut)
        {
            Terminal.Info("unspoken: command timed out and was stopped.");
        }

        return result.ExitCode;
    }

    public static int Audit(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--last"], ["--json", "--verify"]);
        if (a.Has("--verify"))
        {
            var bad = ctx.Audit.Verify();
            if (bad is null)
            {
                Terminal.Info($"Audit chain intact ({ctx.Audit.ReadAll().Count} entries).");
                return 0;
            }

            Terminal.Info($"AUDIT CHAIN BROKEN at entry #{bad}: the log was edited, truncated or corrupted.");
            return (int)ExitCode.Error;
        }

        var last = int.TryParse(a.Get("--last") ?? "20", NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 20;
        IReadOnlyList<AuditEntry> entries = ctx.Audit.ReadAll().TakeLast(last).ToList();
        var locked = false;
        if (entries.Any(e => e.Enc is not null))
        {
            try
            {
                using var vault = ctx.OpenVault(writable: false);
                entries = AuditLog.Decrypt(entries, vault);
            }
            catch (UnspokenException ex) when (ex.Code == ExitCode.Locked)
            {
                locked = true;
            }
        }

        if (a.Has("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(entries.ToList(), UnspokenJson.Default.ListAuditEntry));
            return 0;
        }

        foreach (var e in entries)
        {
            var ts = DateTimeOffset.TryParse(e.Ts, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
                ? t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
                : e.Ts;
            var who = e.Agent is null ? e.User : $"{e.User}/{e.Agent}";
            var detail = e.Enc is not null && e.Secret is null && e.Detail is null && e.Agent is null ? "[encrypted]" : e.Detail;
            Console.WriteLine($"{ts}  {(e.Ok ? "ok  " : "FAIL")}  {e.Action,-8} {e.Secret ?? "-",-24} {who,-24} {detail}");
        }

        if (locked)
        {
            Terminal.Info("Secret names, details and agents are encrypted. Unlock to read them: unspoken unlock");
        }

        return 0;
    }

    public static int Passwd(Context ctx, string[] rest)
    {
        ParsedArgs.Parse(rest, [], []);
        ctx.RequireVault();
        Terminal.RequireInteractive("Changing the master password");
        var current = Terminal.ReadSecret("Current master password: ");
        var next = Terminal.ReadNewPassword();
        try
        {
            Terminal.Info("Re-wrapping vault key...");
            SecretVault.ChangePassword(ctx.Paths, current, next);
        }
        catch (UnspokenException)
        {
            ctx.Audit.Record("passwd", ok: false);
            throw;
        }
        finally
        {
            Array.Clear(current);
            Array.Clear(next);
        }

        ctx.Audit.Record("passwd", ok: true);
        Terminal.Info("Master password changed.");
        return 0;
    }
}

internal static class DotEnv
{
    public static IEnumerable<(string Key, string Value)> Parse(IEnumerable<string> lines)
    {
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            if (line.StartsWith("export ", StringComparison.Ordinal))
            {
                line = line[7..].TrimStart();
            }

            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                continue;
            }

            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[^1] == value[0])
            {
                value = value[1..^1];
            }

            yield return (key, value);
        }
    }
}
