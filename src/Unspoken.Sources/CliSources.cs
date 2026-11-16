using System.Text.Json;

using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>
/// 1Password via its CLI ('op'). References are "item/field" (in the source's vault) or "vault/item/field";
/// without a field, "password" and then "credential" are tried. Tokens reach 'op' only through its environment.
/// </summary>
public sealed class OnePasswordSource(string? vault, string auth, Func<string>? token, string? connectHost, CliRunner? runner = null) : ISecretSource
{
    public const string AppAuth = "app";
    public const string ServiceAccountAuth = "service-account";
    public const string ConnectAuth = "connect";

    private CliRunner Run => runner ?? SourceSupport.DefaultRunner;

    public static OnePasswordSource Create(SourceConfig config, Func<string, string> localSecret, CliRunner? runner = null)
    {
        Func<string>? token = config.Auth switch
        {
            AppAuth => null,
            ServiceAccountAuth or ConnectAuth => () =>
                localSecret(config.ClientSecretRef ?? throw new UnspokenException("This auth needs --token-from <unspoken-secret>.", ExitCode.Usage)),
            _ => throw new UnspokenException($"Unknown auth '{config.Auth}' for 1Password. Use app, service-account or connect.", ExitCode.Usage),
        };
        return new OnePasswordSource(config.OpVault, config.Auth, token,
            config.Auth == ConnectAuth ? SourceSupport.NormalizeAddress(config.VaultUrl, "The 1Password Connect host") : null, runner);
    }

    public string GetSecret(string name, string? version)
    {
        SourceSupport.RejectControlChars(name, "1Password reference");
        var parts = name.Split('/');
        var (v, item, field) = parts.Length switch
        {
            1 => (vault, parts[0], (string?)null),
            2 => (vault, parts[0], parts[1]),
            3 => (parts[0], parts[1], parts[2]),
            _ => throw new UnspokenException("1Password references look like item/field or vault/item/field.", ExitCode.Usage),
        };
        if (v is null)
        {
            throw new UnspokenException("Name the 1Password vault: vault/item/field (or add the source with --vault).", ExitCode.Usage);
        }

        if (parts.Any(p => p.Length == 0))
        {
            throw new UnspokenException("Empty part in the 1Password reference.", ExitCode.Usage);
        }

        foreach (var f in field is null ? new[] { "password", "credential" } : new[] { field })
        {
            var result = Run("op", ["read", $"op://{v}/{item}/{f}", "--no-newline"], Env());
            if (result.ExitCode == 0)
            {
                return result.StdOut;
            }

            if (!IsNotFound(result.StdErr))
            {
                throw Failure(result.StdErr);
            }
        }

        throw new UnspokenException($"'{name}' not found in 1Password{(field is null ? " (no 'password' or 'credential' field; name one: item/field)" : "")}.",
            ExitCode.NotFound);
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        var args = new List<string> { "item", "list", "--format", "json" };
        if (vault is not null)
        {
            args.AddRange(["--vault", vault]);
        }

        var result = Run("op", args, Env());
        if (result.ExitCode != 0)
        {
            throw Failure(result.StdErr);
        }

        using var doc = JsonDocument.Parse(result.StdOut);
        var names = new List<string>();
        foreach (var item in doc.RootElement.EnumerateArray())
        {
            var title = item.TryGetProperty("title", out var t) ? t.GetString() : null;
            if (string.IsNullOrEmpty(title) || title.Contains('/', StringComparison.Ordinal))
            {
                continue;
            }

            var itemVault = item.TryGetProperty("vault", out var iv) && iv.TryGetProperty("name", out var vn) ? vn.GetString() : null;
            names.Add(vault is null && itemVault is not null ? $"{itemVault}/{title}" : title);
        }

        return names;
    }

    private Dictionary<string, string> Env()
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        switch (auth)
        {
            case ServiceAccountAuth:
                env["OP_SERVICE_ACCOUNT_TOKEN"] = token!();
                break;
            case ConnectAuth:
                env["OP_CONNECT_HOST"] = connectHost!;
                env["OP_CONNECT_TOKEN"] = token!();
                break;
        }

        return env;
    }

    private static bool IsNotFound(string stderr) =>
        stderr.Contains("isn't an item", StringComparison.OrdinalIgnoreCase) || stderr.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
        stderr.Contains("does not have a field", StringComparison.OrdinalIgnoreCase) || stderr.Contains("isn't a field", StringComparison.OrdinalIgnoreCase);

    private static UnspokenException Failure(string stderr) =>
        stderr.Contains("signed in", StringComparison.OrdinalIgnoreCase) || stderr.Contains("sign in", StringComparison.OrdinalIgnoreCase)
            ? new UnspokenException("1Password CLI is not signed in. Unlock the 1Password app (CLI integration on), or use a service account.", ExitCode.Locked)
            : stderr.Contains("unauthorized", StringComparison.OrdinalIgnoreCase) || stderr.Contains("forbidden", StringComparison.OrdinalIgnoreCase)
                ? new UnspokenException($"1Password denied access ({SourceSupport.Brief(stderr)}).", ExitCode.Denied)
                : new UnspokenException($"1Password CLI failed: {SourceSupport.Brief(stderr)}");
}

/// <summary>
/// Bitwarden Secrets Manager via its CLI ('bws'). References are secret keys (names) or secret ids.
/// The machine-account access token is an Unspoken secret and reaches 'bws' only through its environment.
/// </summary>
public sealed class BitwardenSource(string? project, Func<string> token, string? serverUrl, CliRunner? runner = null) : ISecretSource
{
    private CliRunner Run => runner ?? SourceSupport.DefaultRunner;

    public static BitwardenSource Create(SourceConfig config, Func<string, string> localSecret, CliRunner? runner = null) =>
        new(config.Project,
            () => localSecret(config.ClientSecretRef ?? throw new UnspokenException("Bitwarden needs --token-from <unspoken-secret>.", ExitCode.Usage)),
            string.IsNullOrEmpty(config.VaultUrl) ? null : SourceSupport.NormalizeAddress(config.VaultUrl, "The Bitwarden server URL"), runner);

    public string GetSecret(string name, string? version)
    {
        SourceSupport.RejectControlChars(name, "Bitwarden secret name");
        if (Guid.TryParse(name, out var id))
        {
            var result = Call(["secret", "get", id.ToString(), "--output", "json"]);
            using var doc = JsonDocument.Parse(result);
            return doc.RootElement.GetProperty("value").GetString() ?? "";
        }

        using var list = JsonDocument.Parse(Call(ListArgs()));
        var matches = list.RootElement.EnumerateArray().Where(s => s.GetProperty("key").GetString() == name).ToList();
        return matches.Count switch
        {
            1 => matches[0].GetProperty("value").GetString() ?? "",
            0 => throw new UnspokenException($"Secret '{name}' not found in Bitwarden Secrets Manager.", ExitCode.NotFound),
            _ => throw new UnspokenException($"{matches.Count} Bitwarden secrets are named '{name}'; link one by its id.", ExitCode.Usage),
        };
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        using var list = JsonDocument.Parse(Call(ListArgs()));
        return list.RootElement.EnumerateArray().Select(s => s.GetProperty("key").GetString() ?? "").Where(k => k.Length > 0).ToList();
    }

    private List<string> ListArgs()
    {
        var args = new List<string> { "secret", "list" };
        if (project is not null)
        {
            args.Add(project);
        }

        args.AddRange(["--output", "json"]);
        return args;
    }

    private string Call(List<string> args)
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal) { ["BWS_ACCESS_TOKEN"] = token() };
        if (serverUrl is not null)
        {
            env["BWS_SERVER_URL"] = serverUrl;
        }

        var result = Run("bws", args, env);
        if (result.ExitCode == 0)
        {
            return result.StdOut;
        }

        throw result.StdErr.Contains("404", StringComparison.Ordinal) || result.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase)
            ? new UnspokenException("Not found in Bitwarden Secrets Manager.", ExitCode.NotFound)
            : result.StdErr.Contains("401", StringComparison.Ordinal) || result.StdErr.Contains("403", StringComparison.Ordinal) ||
              result.StdErr.Contains("access token", StringComparison.OrdinalIgnoreCase)
                ? new UnspokenException($"Bitwarden denied access ({SourceSupport.Brief(result.StdErr)}). Check the machine account token and its project access.",
                    ExitCode.Denied)
                : new UnspokenException($"bws failed: {SourceSupport.Brief(result.StdErr)}");
    }
}
