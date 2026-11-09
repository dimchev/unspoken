using System.Security.Cryptography;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// External secret stores ("sources") and secrets linked to them. Adding/removing a source needs human proof:
/// it decides where Unspoken sends its credentials.
/// </summary>
internal static class SourceCommands
{
    public static int Source(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "list" or "ls" => List(ctx),
            "add" => Add(ctx, args),
            "rm" or "remove" => Remove(ctx, args),
            "test" => Test(ctx, args),
            _ => throw new UnspokenException(SourceUsage, ExitCode.Usage),
        };
    }

    /// <summary>
    /// unspoken link &lt;name&gt; &lt;source&gt;/&lt;secret&gt;[@version]   or   unspoken link --all &lt;source&gt; [--prefix p]
    /// </summary>
    public static int Link(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--tag", "--desc", "--prefix", "--all", "--allow-host"], ["--sensitive", "--force"]);
        var agent = AgentName.FromEnvironment();
        var tags = a.GetAll("--tag");
        var allowHosts = a.GetAll("--allow-host").Select(HostPattern.Normalize).ToList();
        bool? sensitive = a.Has("--sensitive") ? true : null;

        if (a.Get("--all") is { } sourceName)
        {
            if (allowHosts.Count > 0)
            {
                throw new UnspokenException("--allow-host can't be combined with --all; bind hosts per secret with 'unspoken allow-host'.", ExitCode.Usage);
            }

            return LinkAll(ctx, agent, sourceName, a.Get("--prefix") ?? "", tags, sensitive, a.Has("--force"));
        }

        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException(LinkUsage, ExitCode.Usage);
        }

        var name = SecretName.Validate(a.Positionals[0]);
        var (source, external, version) = ParseReference(a.Positionals[1]);

        bool exists;
        bool canCreate;
        using (var current = ctx.OpenVault(writable: false))
        {
            exists = current.Contains(name);
            canCreate = current.EffectivePolicy(agent).CanCreate;
            if (!current.Sources.ContainsKey(source))
            {
                throw new UnspokenException($"Unknown source '{source}'. See: unspoken source list", ExitCode.NotFound);
            }
        }

        if (exists && !a.Has("--force"))
        {
            throw new UnspokenException($"Secret '{name}' already exists. Add --force to replace it (needs human proof).", ExitCode.Usage);
        }

        using var vault = exists || !canCreate || allowHosts.Count > 0
            ? HumanGate.Open(ctx, exists ? $"Replacing '{name}'"
                : allowHosts.Count > 0 ? $"Linking '{name}', allowed to be sent to {string.Join(", ", allowHosts)}"
                : $"Linking '{name}' (policy forbids creating)", writable: true)
            : ctx.OpenVault(writable: true);

        // Prove the link works before saving it (the value is fetched, then discarded).
        vault.Link(name, source, external, version, tags.Count > 0 ? tags : null, a.Get("--desc"), sensitive);
        foreach (var host in allowHosts)
        {
            vault.AllowHost(name, host);
        }
        _ = SecretResolver.Resolve(vault, name, ctx.Broker.SourceFactory);
        vault.Save();
        ctx.Audit.Record("link", ok: true, secret: name, detail: $"{source}:{external}{(version is null ? "" : "@" + version)}");
        Terminal.Info($"Linked '{name}' -> {source}/{external}. The value stays in the source and is fetched only when used.");
        Terminal.Info($"Use it: unspoken run -e {SecretName.ToEnvVar(name)}={name} -- <command>");
        return 0;
    }

    private static int LinkAll(Context ctx, string agent, string source, string prefix, List<string> tags, bool? sensitive, bool force)
    {
        IReadOnlyList<string> names;
        bool canCreate;
        using (var current = ctx.OpenVault(writable: false))
        {
            var config = current.Sources.TryGetValue(source, out var c)
                ? c
                : throw new UnspokenException($"Unknown source '{source}'.", ExitCode.NotFound);
            names = SecretResolver.CreateSource(current, config, ctx.Broker.SourceFactory).ListSecretNames();
            canCreate = current.EffectivePolicy(agent).CanCreate;
        }

        using var vault = force || !canCreate
            ? HumanGate.Open(ctx, force ? $"Linking all of '{source}' with --force" : $"Linking from '{source}' (policy forbids creating)", writable: true)
            : ctx.OpenVault(writable: true);

        var linked = new List<string>();
        var skipped = new List<string>();
        foreach (var external in names)
        {
            var name = prefix + external;
            if (name.Length > 64 || (vault.Contains(name) && !force))
            {
                skipped.Add(name);
                continue;
            }

            vault.Link(name, source, external, null, tags.Count > 0 ? tags : null, sensitive: sensitive);
            linked.Add(name);
        }

        vault.Save();
        ctx.Audit.Record("link", ok: true, detail: $"{linked.Count} secrets from {source}");
        Terminal.Info($"Linked {linked.Count} of {names.Count} secrets from '{source}': {string.Join(", ", linked)}");
        if (skipped.Count > 0)
        {
            Terminal.Info($"  skipped (already exist or name too long): {string.Join(", ", skipped)}");
        }

        return 0;
    }

    private static int List(Context ctx)
    {
        using var vault = ctx.OpenVault(writable: false);
        if (vault.Sources.Count == 0)
        {
            Terminal.Info("No sources. Add one: unspoken source add <name> --azure-keyvault <vault>");
            return 0;
        }

        foreach (var (name, c) in vault.Sources)
        {
            var linked = vault.List().Count(i => i.LinkedTo?.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase) == true);
            Console.WriteLine($"{name,-16} {c.Kind,-15} {c.VaultUrl}  auth={c.Auth}  linked secrets: {linked}");
        }

        return 0;
    }

    private static int Add(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--azure-keyvault", "--auth", "--tenant", "--client-id", "--client-secret-from"], []);
        if (a.Positionals.Count != 1 || a.Get("--azure-keyvault") is not { } vaultArg)
        {
            throw new UnspokenException(SourceUsage, ExitCode.Usage);
        }

        var name = SecretName.Validate(a.Positionals[0]);
        var auth = a.Get("--auth") ?? AzureTokenProviders.AzureCli;
        var config = new SourceConfig
        {
            Kind = SourceConfig.AzureKeyVault,
            VaultUrl = AzureKeyVaultSource.NormalizeVaultUrl(vaultArg),
            Auth = auth,
            TenantId = a.Get("--tenant"),
            ClientId = a.Get("--client-id"),
            ClientSecretRef = a.Get("--client-secret-from"),
        };

        if (auth == AzureTokenProviders.ServicePrincipal && (config.TenantId is null || config.ClientId is null || config.ClientSecretRef is null))
        {
            throw new UnspokenException(
                "Service principal auth needs --tenant, --client-id and --client-secret-from <unspoken-secret> " +
                "(store the client secret first: unspoken set <name> --sensitive).",
                ExitCode.Usage);
        }

        var dek = HumanGate.Require(ctx, $"Adding source '{name}' ({config.VaultUrl})");
        try
        {
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            if (config.ClientSecretRef is { } secretRef)
            {
                if (!vault.Contains(secretRef) || vault.GetLink(secretRef) is not null)
                {
                    throw new UnspokenException($"'{secretRef}' must be a local Unspoken secret holding the client secret.", ExitCode.NotFound);
                }

                // The client secret unlocks the whole Key Vault: make sure agents can't use it directly.
                vault.SetSensitive(secretRef, true);
            }

            vault.SetSource(name, config);
            vault.Save();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        ctx.Audit.Record("source", ok: true, detail: $"add {name} {config.VaultUrl} auth={auth}");
        Terminal.Info($"Added source '{name}'. Check it with: unspoken source test {name}");
        if (auth == AzureTokenProviders.AzureCli)
        {
            Terminal.Warn("With azure-cli auth, any process signed in as you - including an AI agent with a shell - can also read this " +
                          "Key Vault directly via 'az'. For real isolation use --auth service-principal, with the client secret stored only in Unspoken.");
        }

        return 0;
    }

    private static int Remove(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken source rm <name>", ExitCode.Usage);
        }

        using var vault = HumanGate.Open(ctx, $"Removing source '{a.Positionals[0]}'", writable: true);
        if (!vault.RemoveSource(a.Positionals[0]))
        {
            throw new UnspokenException($"No source '{a.Positionals[0]}'.", ExitCode.NotFound);
        }

        vault.Save();
        ctx.Audit.Record("source", ok: true, detail: $"rm {a.Positionals[0]}");
        Terminal.Info("Removed.");
        return 0;
    }

    private static int Test(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken source test <name>", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: false);
        var config = vault.Sources.TryGetValue(a.Positionals[0], out var c)
            ? c
            : throw new UnspokenException($"No source '{a.Positionals[0]}'.", ExitCode.NotFound);
        var names = SecretResolver.CreateSource(vault, config, ctx.Broker.SourceFactory).ListSecretNames();
        Terminal.Info($"OK: signed in via {config.Auth} and listed {names.Count} secrets in {config.VaultUrl} (names only, no values read).");
        return 0;
    }

    /// <summary>"kv/db-password@abc123" -> (kv, db-password, abc123)</summary>
    internal static (string Source, string External, string? Version) ParseReference(string reference)
    {
        var slash = reference.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 || slash == reference.Length - 1)
        {
            throw new UnspokenException("Reference must look like <source>/<secret-name>[@version].", ExitCode.Usage);
        }

        var source = reference[..slash];
        var rest = reference[(slash + 1)..];
        var at = rest.IndexOf('@', StringComparison.Ordinal);
        return at < 0 ? (source, rest, null) : (source, rest[..at], rest[(at + 1)..]);
    }

    private const string SourceUsage = """
        Usage:
          unspoken source add <name> --azure-keyvault <vault-name|https://...vault.azure.net>
                          [--auth azure-cli|managed-identity|service-principal]
                          [--tenant <id>] [--client-id <id>] [--client-secret-from <unspoken-secret>]   [human proof]
          unspoken source list
          unspoken source test <name>        Sign in and list secret names (reads no values)
          unspoken source rm <name>          [human proof]
        """;

    private const string LinkUsage = """
        Usage:
          unspoken link <name> <source>/<secret>[@version] [--tag t] [--desc d] [--sensitive] [--force]
          unspoken link --all <source> [--prefix p] [--tag t] [--sensitive] [--force]
        """;
}
