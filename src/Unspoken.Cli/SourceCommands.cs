using System.Security.Cryptography;
using Unspoken.Core;
using Unspoken.Sources;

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

        if (vault.Teams.ContainsKey(source))
        {
            // Reading the value could file a team approval request; existence is enough here.
            if (!TeamVault.Exists(vault, source, external))
            {
                throw new UnspokenException($"'{external}' not found in team '{source}'. See: unspoken team secrets {source}", ExitCode.NotFound);
            }
        }
        else
        {
            _ = SecretResolver.Resolve(vault, name, ctx.Broker.SourceFactory);
        }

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
            var name = SecretName.FromExternal(prefix + external);
            if (name is null || (vault.Contains(name) && !force))
            {
                skipped.Add(prefix + external);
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
            Terminal.Info("No sources. Add one: unspoken source add <name> --azure-keyvault <vault> (see: unspoken source help)");
            return 0;
        }

        foreach (var (name, c) in vault.Sources)
        {
            var linked = vault.List().Count(i => i.LinkedTo?.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase) == true);
            Console.WriteLine($"{name,-16} {c.Kind,-20} {Describe(c)}  auth={c.Auth}  linked secrets: {linked}");
        }

        return 0;
    }

    private static int Add(Context ctx, string[] rest)
    {
        var (name, config) = ParseAdd(rest);
        var dek = HumanGate.Require(ctx, $"Adding source '{name}' ({Describe(config)})");
        try
        {
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            if (vault.Teams.ContainsKey(name))
            {
                throw new UnspokenException($"'{name}' is already a team here.", ExitCode.Usage);
            }

            if (config.ClientSecretRef is { } secretRef)
            {
                if (!vault.Contains(secretRef) || vault.GetLink(secretRef) is not null)
                {
                    throw new UnspokenException($"'{secretRef}' must be a local Unspoken secret holding the credential (store it first: " +
                                                $"unspoken set {secretRef} --sensitive).", ExitCode.NotFound);
                }

                // The credential unlocks the whole source: make sure agents can't use it directly.
                vault.SetSensitive(secretRef, true);
            }

            vault.SetSource(name, config);
            vault.Save();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        ctx.Audit.Record("source", ok: true, detail: $"add {name} {config.Kind} {Describe(config)} auth={config.Auth}");
        Terminal.Info($"Added source '{name}'. Check it with: unspoken source test {name}");
        if (WeakAuthWarning(config) is { } warning)
        {
            Terminal.Warn(warning);
        }

        return 0;
    }

    /// <summary>'source add' arguments -> validated config (no vault access, no network).</summary>
    internal static (string Name, SourceConfig Config) ParseAdd(string[] rest)
    {
        var a = ParsedArgs.Parse(rest,
            ["--azure-keyvault", "--hashicorp-vault", "--aws-secrets-manager", "--gcp-secret-manager", "--auth", "--tenant", "--client-id",
             "--client-secret-from", "--token-from", "--secret-id-from", "--secret-key-from", "--key-from", "--role-id", "--access-key-id",
             "--mount", "--kv", "--namespace", "--profile", "--vault", "--project", "--server-url", "--connect-host", "--filter"],
            ["--1password", "--bitwarden", "--windows-credentials"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(SourceUsage, ExitCode.Usage);
        }

        return (SecretName.Validate(a.Positionals[0]), BuildConfig(a));
    }

    private static SourceConfig BuildConfig(ParsedArgs a)
    {
        var kinds = new (string Option, string Kind)[]
        {
            ("--azure-keyvault", SourceConfig.AzureKeyVault), ("--hashicorp-vault", SourceConfig.HashiCorpVault),
            ("--aws-secrets-manager", SourceConfig.AwsSecretsManager), ("--gcp-secret-manager", SourceConfig.GcpSecretManager),
            ("--1password", SourceConfig.OnePassword), ("--bitwarden", SourceConfig.Bitwarden), ("--windows-credentials", SourceConfig.WindowsCredentials),
        }.Where(k => a.Get(k.Option) is not null || a.Has(k.Option)).ToList();
        if (kinds.Count != 1)
        {
            throw new UnspokenException(SourceUsage, ExitCode.Usage);
        }

        var credentialRefs = new[] { "--client-secret-from", "--token-from", "--secret-id-from", "--secret-key-from", "--key-from" }
            .Select(a.Get).OfType<string>().ToList();
        if (credentialRefs.Count > 1)
        {
            throw new UnspokenException("Give one credential option (--token-from, --key-from, ...).", ExitCode.Usage);
        }

        var kind = kinds[0].Kind;
        var value = a.Get(kinds[0].Option);
        var config = new SourceConfig
        {
            Kind = kind,
            TenantId = a.Get("--tenant"),
            ClientId = a.Get("--client-id") ?? a.Get("--role-id") ?? a.Get("--access-key-id"),
            ClientSecretRef = credentialRefs.FirstOrDefault(),
        };

        string Need(string option, string why) =>
            a.Get(option) ?? throw new UnspokenException($"{why} needs {option}.", ExitCode.Usage);

        switch (kind)
        {
            case SourceConfig.AzureKeyVault:
                config.VaultUrl = AzureKeyVaultSource.NormalizeVaultUrl(value!);
                config.Auth = a.Get("--auth") ?? AzureTokenProviders.AzureCli;
                if (config.Auth == AzureTokenProviders.ServicePrincipal && (config.TenantId is null || config.ClientId is null || config.ClientSecretRef is null))
                {
                    throw new UnspokenException(
                        "Service principal auth needs --tenant, --client-id and --client-secret-from <unspoken-secret> " +
                        "(store the client secret first: unspoken set <name> --sensitive).", ExitCode.Usage);
                }

                break;
            case SourceConfig.HashiCorpVault:
                config.VaultUrl = SourceSupport.NormalizeAddress(value!, "The Vault address");
                config.Auth = a.Get("--auth") ?? (a.Get("--role-id") is null ? HashiCorpVaultSource.TokenAuth : HashiCorpVaultSource.AppRoleAuth);
                config.Mount = a.Get("--mount");
                config.Namespace = a.Get("--namespace");
                config.KvVersion = a.Get("--kv") switch
                {
                    null or "2" => null,
                    "1" => 1,
                    _ => throw new UnspokenException("--kv must be 1 or 2.", ExitCode.Usage),
                };
                if (config.Auth == HashiCorpVaultSource.AppRoleAuth)
                {
                    Need("--role-id", "AppRole auth");
                    Need("--secret-id-from", "AppRole auth");
                }
                else
                {
                    Need("--token-from", "Token auth");
                }

                break;
            case SourceConfig.AwsSecretsManager:
                config.Region = AwsSecretsManagerSource.ValidateRegion(value!);
                config.Auth = a.Get("--auth") ?? (a.Get("--access-key-id") is null ? AwsSecretsManagerSource.AwsCliAuth : AwsSecretsManagerSource.AccessKeyAuth);
                config.Profile = a.Get("--profile");
                if (config.Auth == AwsSecretsManagerSource.AccessKeyAuth)
                {
                    Need("--access-key-id", "Access key auth");
                    Need("--secret-key-from", "Access key auth");
                }

                break;
            case SourceConfig.GcpSecretManager:
                config.Project = GcpSecretManagerSource.ValidateProject(value!);
                config.Auth = a.Get("--auth") ?? (a.Get("--key-from") is null ? GcpSecretManagerSource.GcloudAuth : GcpSecretManagerSource.ServiceAccountAuth);
                if (config.Auth == GcpSecretManagerSource.ServiceAccountAuth)
                {
                    Need("--key-from", "Service account auth");
                }

                break;
            case SourceConfig.OnePassword:
                config.OpVault = a.Get("--vault");
                config.Auth = a.Get("--auth") ?? (a.Get("--connect-host") is not null ? OnePasswordSource.ConnectAuth
                    : a.Get("--token-from") is not null ? OnePasswordSource.ServiceAccountAuth : OnePasswordSource.AppAuth);
                if (config.Auth == OnePasswordSource.ConnectAuth)
                {
                    config.VaultUrl = SourceSupport.NormalizeAddress(Need("--connect-host", "Connect auth"), "The 1Password Connect host");
                }

                if (config.Auth != OnePasswordSource.AppAuth)
                {
                    Need("--token-from", $"{config.Auth} auth");
                }

                break;
            case SourceConfig.Bitwarden:
                config.Auth = "access-token";
                config.Project = a.Get("--project");
                config.VaultUrl = a.Get("--server-url") is { } server ? SourceSupport.NormalizeAddress(server, "The Bitwarden server URL") : "";
                Need("--token-from", "Bitwarden");
                break;
            case SourceConfig.WindowsCredentials:
                if (!OperatingSystem.IsWindows())
                {
                    throw new UnspokenException("Windows Credential Manager is only available on Windows.", ExitCode.Usage);
                }

                config.Auth = "current-user";
                config.Filter = a.Get("--filter");
                break;
        }

        string[] validAuth = kind switch
        {
            SourceConfig.AzureKeyVault => [AzureTokenProviders.AzureCli, AzureTokenProviders.ManagedIdentity, AzureTokenProviders.ServicePrincipal],
            SourceConfig.HashiCorpVault => [HashiCorpVaultSource.TokenAuth, HashiCorpVaultSource.AppRoleAuth],
            SourceConfig.AwsSecretsManager => [AwsSecretsManagerSource.AwsCliAuth, AwsSecretsManagerSource.AccessKeyAuth],
            SourceConfig.GcpSecretManager => [GcpSecretManagerSource.GcloudAuth, GcpSecretManagerSource.ServiceAccountAuth, GcpSecretManagerSource.MetadataAuth],
            SourceConfig.OnePassword => [OnePasswordSource.AppAuth, OnePasswordSource.ServiceAccountAuth, OnePasswordSource.ConnectAuth],
            _ => [config.Auth],
        };
        if (!validAuth.Contains(config.Auth, StringComparer.Ordinal))
        {
            throw new UnspokenException($"--auth must be one of: {string.Join(", ", validAuth)}.", ExitCode.Usage);
        }

        return config;
    }

    internal static string Describe(SourceConfig c) => c.Kind switch
    {
        SourceConfig.AwsSecretsManager => $"AWS {c.Region}",
        SourceConfig.GcpSecretManager => $"GCP project {c.Project}",
        SourceConfig.OnePassword => c.OpVault is null ? "1Password" : $"1Password vault {c.OpVault}",
        SourceConfig.Bitwarden => c.Project is null ? "Bitwarden Secrets Manager" : $"Bitwarden project {c.Project}",
        SourceConfig.WindowsCredentials => c.Filter is null ? "Windows Credential Manager" : $"Windows Credential Manager ({c.Filter})",
        SourceConfig.HashiCorpVault => $"{c.VaultUrl} mount={c.Mount ?? "secret"}",
        _ => c.VaultUrl,
    };

    /// <summary>Auth modes that any process running as the user (including an agent with a shell) can use on its own.</summary>
    private static string? WeakAuthWarning(SourceConfig c) => (c.Kind, c.Auth) switch
    {
        (SourceConfig.AzureKeyVault, AzureTokenProviders.AzureCli) =>
            "With azure-cli auth, any process signed in as you - including an AI agent with a shell - can also read this Key Vault via 'az'. " +
            "For real isolation use --auth service-principal, with the client secret stored only in Unspoken.",
        (SourceConfig.AwsSecretsManager, AwsSecretsManagerSource.AwsCliAuth) =>
            "With aws-cli auth, an agent with a shell can also use 'aws secretsmanager' itself. For isolation use --access-key-id with --secret-key-from.",
        (SourceConfig.GcpSecretManager, GcpSecretManagerSource.GcloudAuth) =>
            "With gcloud auth, an agent with a shell can also use 'gcloud secrets' itself. For isolation use --key-from <service-account-key secret>.",
        (SourceConfig.OnePassword, OnePasswordSource.AppAuth) =>
            "With app auth, an agent with a shell can also run 'op' while the 1Password app is unlocked. For isolation use a service account (--token-from).",
        (SourceConfig.WindowsCredentials, _) =>
            "Any process running as you can read Windows Credential Manager directly. Use this source for convenience, not isolation.",
        _ => null,
    };

    private static int Remove(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken source rm <name>", ExitCode.Usage);
        }

        using var vault = HumanGate.Open(ctx, $"Removing source '{a.Positionals[0]}'", writable: true);
        if (vault.Teams.ContainsKey(a.Positionals[0]))
        {
            throw new UnspokenException($"'{a.Positionals[0]}' is a team. Use: unspoken team leave {a.Positionals[0]}", ExitCode.Usage);
        }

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
        Terminal.Info($"OK: signed in via {config.Auth} and listed {names.Count} secrets in {Describe(config)} (names only, no values read).");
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
          unspoken source add <name> <kind> [options]                                          [human proof]
            --azure-keyvault <vault>        [--auth azure-cli|managed-identity|service-principal --tenant t --client-id c --client-secret-from s]
            --hashicorp-vault <https://addr> --token-from s | --role-id r --secret-id-from s   [--mount secret] [--kv 1|2] [--namespace ns]
            --aws-secrets-manager <region>  [--profile p] | --access-key-id AKIA... --secret-key-from s
            --gcp-secret-manager <project>  [--auth gcloud|metadata] | --key-from <service-account-key secret>
            --1password [--vault v]         [--token-from <service-account token>] | --connect-host https://.. --token-from s
            --bitwarden --token-from <machine-account token> [--project id] [--server-url https://..]
            --windows-credentials [--filter 'git:*']
          unspoken source list
          unspoken source test <name>        Sign in and list secret names (reads no values)
          unspoken source rm <name>          [human proof]
        Credentials (-from) are local Unspoken secrets; they're marked sensitive automatically.
        References for link: hv/app/db#password, aws/prod/db#password, gcp/api-key, op/Item/field, bw/KEY, wincred/git:https://github.com
        """;

    private const string LinkUsage = """
        Usage:
          unspoken link <name> <source>/<secret>[@version] [--tag t] [--desc d] [--sensitive] [--force]
          unspoken link --all <source> [--prefix p] [--tag t] [--sensitive] [--force]
        """;
}
