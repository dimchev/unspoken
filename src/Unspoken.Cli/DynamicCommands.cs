using System.Globalization;
using System.Security.Cryptography;
using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Cli;

/// <summary>
/// Dynamic secrets: credentials minted per use (temporary DB logins, STS sessions, Entra tokens, Vault leases) and revoked
/// afterwards. Defining one needs human proof: it decides which admin credential mints what.
/// </summary>
internal static class DynamicCommands
{
    public static int Run(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "list" or "ls" => List(ctx),
            "add" => Add(ctx, args),
            "test" => Test(ctx, args),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    /// <summary>unspoken leases [--sweep | --revoke-all]</summary>
    public static int Leases(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--sweep", "--revoke-all"]);
        if (a.Has("--sweep") || a.Has("--revoke-all"))
        {
            var revoked = ctx.Broker.SweepExpiredLeases(all: a.Has("--revoke-all"));
            Terminal.Info($"Revoked {revoked} lease(s).");
        }

        var leases = ctx.Broker.ActiveLeases();
        if (leases.Count == 0)
        {
            Terminal.Info("No active leases: every minted credential has been revoked.");
            return 0;
        }

        foreach (var l in leases.OrderBy(l => l.Expires))
        {
            var state = l.Expires <= DateTimeOffset.UtcNow ? "EXPIRED, not yet revoked" : $"until {l.Expires.ToLocalTime():HH:mm}";
            Console.WriteLine($"{l.Secret,-24} {l.Config.Kind,-18} {state}  (minted {l.Created.ToLocalTime():yyyy-MM-dd HH:mm})");
        }

        if (leases.Any(l => l.Expires <= DateTimeOffset.UtcNow))
        {
            Terminal.Warn("Some expired leases couldn't be revoked yet (check 'unspoken audit'). Retry: unspoken leases --sweep");
        }

        return 0;
    }

    private static int List(Context ctx)
    {
        using var vault = ctx.OpenVault(writable: false);
        var dynamic = vault.List().Where(i => i.LinkedTo?.StartsWith("dynamic:", StringComparison.Ordinal) == true).ToList();
        if (dynamic.Count == 0)
        {
            Terminal.Info("No dynamic secrets. Add one: unspoken dynamic add <name> --postgres host/db ... (see: unspoken dynamic help)");
            return 0;
        }

        foreach (var info in dynamic)
        {
            var config = vault.GetDynamic(info.Name)!;
            var leases = vault.Leases.Count(l => string.Equals(l.Secret, info.Name, StringComparison.OrdinalIgnoreCase));
            Console.WriteLine($"{info.Name,-24} {config.Kind,-18} {Describe(config)}  ttl={config.TtlMinutes}m  active leases: {leases}" +
                              (info.Sensitive ? "  [sensitive]" : ""));
        }

        return 0;
    }

    private static int Add(Context ctx, string[] rest)
    {
        var (name, config, tags, description, sensitive) = ParseAdd(rest);
        var dek = HumanGate.Require(ctx, $"Adding dynamic secret '{name}' ({config.Kind}: {Describe(config)})");
        try
        {
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            if (vault.Contains(name) && vault.GetDynamic(name) is null)
            {
                throw new UnspokenException($"'{name}' already exists as a regular secret. Pick another name or remove it first.", ExitCode.Usage);
            }

            vault.SetDynamic(name, config, tags.Count > 0 ? tags : null, description, sensitive ? true : null);
            if (config.CredentialRef is { } credential)
            {
                // The minting credential can create logins/sessions: agents must never use it directly.
                vault.SetSensitive(credential, true);
            }

            vault.Save();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        ctx.Audit.Record("dynamic", ok: true, secret: name, detail: $"add {config.Kind} {Describe(config)} ttl={config.TtlMinutes}m");
        Terminal.Info($"Added dynamic secret '{name}'. Each use mints a fresh {config.Kind} credential and revokes it afterwards.");
        Terminal.Info($"Check it: unspoken dynamic test {name}");
        Terminal.Info($"Use it:   {UseHint(name, config)}");
        return 0;
    }

    private static int Test(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken dynamic test <name>", ExitCode.Usage);
        }

        var name = a.Positionals[0];
        DynamicConfig config;
        using (var vault = ctx.OpenVault(writable: false))
        {
            config = vault.GetDynamic(name) ?? throw new UnspokenException($"'{name}' is not a dynamic secret.", ExitCode.NotFound);
        }

        // Same path as an agent's use (policy, approval, audit, lease), without running anything.
        var prepared = ctx.Broker.PrepareSecrets(AgentName.FromEnvironment(), [name], "dynamic-test", "test", $"test {name}");
        try
        {
            Terminal.Info($"OK: minted a {config.Kind} credential" +
                          (prepared.ExtraEnv is { Count: > 0 } env ? $" (with {string.Join(", ", env.Keys)})" : "") + ".");
        }
        finally
        {
            ctx.Broker.Release(prepared);
        }

        var left = ctx.Broker.ActiveLeases().Count(l => prepared.Leases?.Contains(l.Id) == true);
        Terminal.Info(left == 0
            ? "Revoked it again. Nothing was shown or stored."
            : "Couldn't revoke it yet (see 'unspoken audit'); it expires on its own. Retry: unspoken leases --sweep");
        return left == 0 ? 0 : (int)ExitCode.Error;
    }

    internal static (string Name, DynamicConfig Config, List<string> Tags, string? Description, bool Sensitive) ParseAdd(string[] rest)
    {
        var a = ParsedArgs.Parse(rest,
            ["--postgres", "--sqlserver", "--azure-token", "--aws-assume-role", "--hashicorp-creds", "--admin-user", "--admin-password-from",
             "--grant", "--sslmode", "--auth", "--tenant", "--client-id", "--client-secret-from", "--region", "--access-key-id",
             "--secret-key-from", "--profile", "--value-field", "--env", "--ttl", "--tag", "--desc"],
            ["--contained", "--trust-server-certificate", "--sensitive"]);
        var kinds = new (string Option, string Kind)[]
        {
            ("--postgres", DynamicConfig.Postgres), ("--sqlserver", DynamicConfig.SqlServer), ("--azure-token", DynamicConfig.AzureToken),
            ("--aws-assume-role", DynamicConfig.AwsSts), ("--hashicorp-creds", DynamicConfig.HashiCorp),
        }.Where(k => a.Get(k.Option) is not null).ToList();
        if (a.Positionals.Count != 1 || kinds.Count != 1)
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var name = SecretName.Validate(a.Positionals[0]);
        var value = a.Get(kinds[0].Option)!;
        var config = new DynamicConfig { Kind = kinds[0].Kind };
        var ttl = a.Get("--ttl") is { } t ? Duration.Parse(t) : TimeSpan.FromMinutes(15);
        config.TtlMinutes = (int)Math.Clamp(ttl.TotalMinutes, 1, 720);

        string Need(string option, string why) => a.Get(option) ?? throw new UnspokenException($"{why} needs {option}.", ExitCode.Usage);
        void Set(string key, string? v)
        {
            if (v is not null)
            {
                config.Settings[key] = v;
            }
        }

        switch (config.Kind)
        {
            case DynamicConfig.Postgres:
            {
                var (host, port, database) = SplitServer(value, ':');
                Set("host", host);
                Set("port", port);
                Set("database", database);
                Set("admin-user", Need("--admin-user", "PostgreSQL"));
                config.CredentialRef = Need("--admin-password-from", "PostgreSQL");
                Set("sslmode", a.Get("--sslmode"));
                config.Grants = a.GetAll("--grant").Select(PostgresMinter.ValidateRole).ToList();
                break;
            }

            case DynamicConfig.SqlServer:
            {
                var slash = value.LastIndexOf('/');
                if (slash <= 0 || slash == value.Length - 1)
                {
                    throw new UnspokenException("--sqlserver takes server[,port]/database.", ExitCode.Usage);
                }

                Set("server", value[..slash]);
                Set("database", value[(slash + 1)..]);
                Set("admin-user", Need("--admin-user", "SQL Server"));
                config.CredentialRef = Need("--admin-password-from", "SQL Server");
                Set("contained", a.Has("--contained") ? "true" : null);
                Set("trust-server-certificate", a.Has("--trust-server-certificate") ? "true" : null);
                config.Grants = a.GetAll("--grant").Select(SqlServerMinter.ValidateRole).ToList();
                break;
            }

            case DynamicConfig.AzureToken:
            {
                Set("resource", AzureTokenMinter.NormalizeResource(value));
                var auth = a.Get("--auth") ?? (a.Get("--client-secret-from") is null ? AzureTokenProviders.ManagedIdentity : AzureTokenProviders.ServicePrincipal);
                if (auth is not (AzureTokenProviders.ManagedIdentity or AzureTokenProviders.ServicePrincipal or AzureTokenProviders.AzureCli))
                {
                    throw new UnspokenException("--auth must be managed-identity, service-principal or azure-cli.", ExitCode.Usage);
                }

                Set("auth", auth);
                Set("tenant", a.Get("--tenant"));
                Set("client-id", a.Get("--client-id"));
                if (auth == AzureTokenProviders.ServicePrincipal)
                {
                    Need("--tenant", "Service principal auth");
                    Need("--client-id", "Service principal auth");
                    config.CredentialRef = Need("--client-secret-from", "Service principal auth");
                }

                break;
            }

            case DynamicConfig.AwsSts:
            {
                Set("role-arn", AwsStsMinter.ValidateRoleArn(value));
                Set("region", AwsSecretsManagerSource.ValidateRegion(a.Get("--region") ?? "us-east-1"));
                if (a.Get("--access-key-id") is { } keyId)
                {
                    Set("auth", AwsSecretsManagerSource.AccessKeyAuth);
                    Set("access-key-id", keyId);
                    config.CredentialRef = Need("--secret-key-from", "Access key auth");
                }
                else
                {
                    Set("auth", AwsSecretsManagerSource.AwsCliAuth);
                    Set("profile", a.Get("--profile"));
                }

                config.TtlMinutes = Math.Max(config.TtlMinutes, 15);
                break;
            }

            case DynamicConfig.HashiCorp:
            {
                var slash = value.IndexOf('/', StringComparison.Ordinal);
                if (slash <= 0)
                {
                    throw new UnspokenException("--hashicorp-creds takes <source>/<path>, e.g. hv/database/creds/readonly.", ExitCode.Usage);
                }

                Set("source", value[..slash]);
                Set("path", HashiCorpDynamicMinter.ValidatePath(value[(slash + 1)..]));
                Set("value-field", a.Get("--value-field"));
                foreach (var spec in a.GetAll("--env"))
                {
                    var eq = spec.IndexOf('=', StringComparison.Ordinal);
                    if (eq <= 0 || !SecretName.IsValidEnvVar(spec[..eq]) || eq == spec.Length - 1)
                    {
                        throw new UnspokenException("--env takes VAR=field, e.g. PGUSER=username.", ExitCode.Usage);
                    }

                    config.Env[spec[..eq]] = spec[(eq + 1)..];
                }

                break;
            }
        }

        return (name, config, a.GetAll("--tag"), a.Get("--desc"), a.Has("--sensitive"));
    }

    /// <summary>"db.example.com:5433/app" -> (db.example.com, 5433, app)</summary>
    private static (string Host, string? Port, string Database) SplitServer(string value, char portSeparator)
    {
        var slash = value.LastIndexOf('/');
        if (slash <= 0 || slash == value.Length - 1)
        {
            throw new UnspokenException("--postgres takes host[:port]/database.", ExitCode.Usage);
        }

        var server = value[..slash];
        var database = value[(slash + 1)..];
        var colon = server.LastIndexOf(portSeparator);
        if (colon > 0 && int.TryParse(server[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and < 65536)
        {
            return (server[..colon], port.ToString(CultureInfo.InvariantCulture), database);
        }

        return (server, null, database);
    }

    private static string Describe(DynamicConfig c) => c.Kind switch
    {
        DynamicConfig.Postgres => $"{c.OptionalSetting("host")}/{c.OptionalSetting("database")} roles={string.Join(",", c.Grants)}",
        DynamicConfig.SqlServer => $"{c.OptionalSetting("server")}/{c.OptionalSetting("database")} roles={string.Join(",", c.Grants)}" +
                                   (c.OptionalSetting("contained") == "true" ? " (contained)" : ""),
        DynamicConfig.AzureToken => $"{c.OptionalSetting("resource")} via {c.OptionalSetting("auth")}",
        DynamicConfig.AwsSts => $"{c.OptionalSetting("role-arn")} in {c.OptionalSetting("region")}",
        DynamicConfig.HashiCorp => $"{c.OptionalSetting("source")}/{c.OptionalSetting("path")}",
        _ => c.Kind,
    };

    private static string UseHint(string name, DynamicConfig c) => c.Kind switch
    {
        DynamicConfig.Postgres => $"unspoken run -e PGPASSWORD={name} -- psql   (PGHOST, PGUSER, ... are set for you)",
        DynamicConfig.SqlServer => $"unspoken run -e SQLCMDPASSWORD={name} -- sqlcmd   (SQLCMDSERVER, SQLCMDUSER, ... are set for you)",
        DynamicConfig.AzureToken => $"unspoken http GET {c.OptionalSetting("resource")}/... --auth bearer:{name}   (bind the host first: unspoken allow-host {name} <host>)",
        DynamicConfig.AwsSts => $"unspoken run -e AWS_SECRET_ACCESS_KEY={name} -- aws s3 ls   (key id, session token and region are set for you)",
        _ => $"unspoken run -e VAR={name} -- <command>",
    };

    private const string Usage = """
        Usage:
          unspoken dynamic add <name> <kind> [--ttl 15m] [--tag t] [--desc d] [--sensitive]                    [human proof]
            --postgres host[:port]/db   --admin-user u --admin-password-from <s> [--grant role,...] [--sslmode require]
            --sqlserver server[,port]/db --admin-user u --admin-password-from <s> [--grant db_datareader,...] [--contained]
                                        [--trust-server-certificate]
            --azure-token <resource>    [--auth managed-identity|azure-cli] | --tenant t --client-id c --client-secret-from <s>
            --aws-assume-role <role-arn> [--region r] [--profile p] | --access-key-id AKIA.. --secret-key-from <s>
            --hashicorp-creds <source>/<path> [--value-field password] [--env PGUSER=username]
          unspoken dynamic list | test <name>
          unspoken leases [--sweep | --revoke-all]     minted credentials not yet revoked
        Each use mints a fresh credential (temporary login, STS session, token, Vault lease) and revokes it right after.
        """;
}
