using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>
/// HashiCorp Vault (or OpenBao) KV engine over REST. References are "path/to/secret#field"; a secret with a single field
/// (or a field named "value") needs no "#field".
/// </summary>
public sealed partial class HashiCorpVaultSource(string address, string? mount, int? kvVersion, string? ns, IAccessTokenProvider tokens,
    HttpClient? http = null) : ISecretSource
{
    public const string TokenAuth = "token";
    public const string AppRoleAuth = "approle";
    private const int MaxListed = 2000;

    private readonly string _address = SourceSupport.NormalizeAddress(address, "The Vault address");
    private readonly string _mount = ValidatePath(mount ?? "secret", "mount");
    private readonly int _kv = kvVersion ?? 2;
    private HttpClient Http => http ?? SourceSupport.SharedHttp;

    public static IAccessTokenProvider CreateTokens(SourceConfig config, Func<string, string> localSecret, HttpClient? http = null) =>
        config.Auth switch
        {
            TokenAuth => new StaticTokenProvider(() =>
                localSecret(config.ClientSecretRef ?? throw new UnspokenException("Token auth needs --token-from <unspoken-secret>.", ExitCode.Usage))),
            AppRoleAuth => new AppRoleTokenProvider(config.VaultUrl, config.Namespace,
                config.ClientId ?? throw new UnspokenException("AppRole auth needs --role-id.", ExitCode.Usage),
                () => localSecret(config.ClientSecretRef ?? throw new UnspokenException("AppRole auth needs --secret-id-from.", ExitCode.Usage)), http),
            _ => throw new UnspokenException($"Unknown auth '{config.Auth}' for HashiCorp Vault. Use token or approle.", ExitCode.Usage),
        };

    public string GetSecret(string name, string? version)
    {
        var (path, field) = SourceSupport.SplitField(name);
        ValidatePath(path, "secret path");
        if (version is not null && !int.TryParse(version, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            throw new UnspokenException("HashiCorp Vault versions are numbers.", ExitCode.Usage);
        }

        var url = _kv == 2
            ? $"{_address}/v1/{_mount}/data/{path}{(version is null ? "" : "?version=" + version)}"
            : $"{_address}/v1/{_mount}/{path}";
        using var doc = Send(url, path);
        var data = doc.RootElement.GetProperty("data");
        if (_kv == 2)
        {
            data = data.GetProperty("data");
        }

        if (data.ValueKind != JsonValueKind.Object)
        {
            throw new UnspokenException($"'{path}' has no data (deleted version?).", ExitCode.NotFound);
        }

        var fields = data.EnumerateObject().ToList();
        var chosen = field is not null ? fields.FirstOrDefault(f => f.Name == field)
            : fields.Count == 1 ? fields[0]
            : fields.FirstOrDefault(f => f.Name == "value");
        if (chosen.Value.ValueKind == JsonValueKind.Undefined)
        {
            throw new UnspokenException(field is not null
                ? $"'{path}' has no field '{field}'."
                : $"'{path}' has several fields ({string.Join(", ", fields.Select(f => f.Name))}). Link one: {path}#<field>", ExitCode.NotFound);
        }

        return chosen.Value.ValueKind == JsonValueKind.String ? chosen.Value.GetString()! : chosen.Value.GetRawText();
    }

    /// <summary>All secret paths under the mount (recursive, names only).</summary>
    public IReadOnlyList<string> ListSecretNames()
    {
        var result = new List<string>();
        var pending = new Queue<string>([""]);
        while (pending.Count > 0 && result.Count < MaxListed)
        {
            var prefix = pending.Dequeue();
            var url = _kv == 2 ? $"{_address}/v1/{_mount}/metadata/{prefix}?list=true" : $"{_address}/v1/{_mount}/{prefix}?list=true";
            using var doc = Send(url, null, notFoundIsEmpty: true);
            if (!doc.RootElement.TryGetProperty("data", out var data) || !data.TryGetProperty("keys", out var keys))
            {
                continue;
            }

            foreach (var key in keys.EnumerateArray().Select(k => k.GetString() ?? ""))
            {
                if (key.Length == 0 || key.Contains("..", StringComparison.Ordinal))
                {
                    continue;
                }

                if (key.EndsWith('/'))
                {
                    pending.Enqueue(prefix + key);
                }
                else
                {
                    result.Add(prefix + key);
                }
            }
        }

        return result;
    }

    private JsonDocument Send(string url, string? secret, bool notFoundIsEmpty = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add("X-Vault-Token", tokens.GetToken());
        request.Headers.Add("X-Vault-Request", "true");
        if (ns is not null)
        {
            request.Headers.Add("X-Vault-Namespace", ns);
        }

        return SourceSupport.SendJson(Http, request, $"HashiCorp Vault {_address}", secret,
            "The token or AppRole needs a policy with 'read' (and 'list' for linking all) on this path.", notFoundIsEmpty);
    }

    private static string ValidatePath(string path, string what) =>
        PathRegex().IsMatch(path) && !path.Split('/').Any(s => s is "." or "..")
            ? path
            : throw new UnspokenException($"Invalid HashiCorp Vault {what} '{path}'.", ExitCode.Usage);

    [GeneratedRegex("^[A-Za-z0-9_.@-]+(/[A-Za-z0-9_.@-]+)*$")]
    private static partial Regex PathRegex();
}

/// <summary>AppRole login: the secret id lives in Unspoken; the client token is cached until shortly before its lease ends.</summary>
public sealed class AppRoleTokenProvider(string address, string? ns, string roleId, Func<string> secretId, HttpClient? http = null) : CachedTokenProvider
{
    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var url = $"{SourceSupport.NormalizeAddress(address, "The Vault address")}/v1/auth/approle/login";
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("role_id", roleId);
            w.WriteString("secret_id", secretId());
            w.WriteEndObject();
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(buffer.ToArray()) };
        if (ns is not null)
        {
            request.Headers.Add("X-Vault-Namespace", ns);
        }

        using var doc = SourceSupport.SendJson(http ?? SourceSupport.SharedHttp, request, "HashiCorp Vault AppRole login", null,
            "Check the role id and the secret id.");
        var auth = doc.RootElement.GetProperty("auth");
        var token = auth.GetProperty("client_token").GetString() ?? throw new UnspokenException("AppRole login returned no token.");
        var lease = auth.TryGetProperty("lease_duration", out var l) && l.ValueKind == JsonValueKind.Number ? l.GetInt64() : 600;
        return (token, DateTimeOffset.UtcNow.AddSeconds(Math.Max(lease, 360)));
    }
}
