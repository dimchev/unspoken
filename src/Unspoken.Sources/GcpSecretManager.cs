using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>
/// Google Cloud Secret Manager over REST. References are secret ids; "name#key" picks one key of a JSON secret.
/// Versions are numbers (default: latest).
/// </summary>
public sealed partial class GcpSecretManagerSource(string project, IAccessTokenProvider tokens, HttpClient? http = null) : ISecretSource
{
    public const string GcloudAuth = "gcloud";
    public const string ServiceAccountAuth = "service-account";
    public const string MetadataAuth = "metadata";
    private const string Api = "https://secretmanager.googleapis.com/v1";

    private readonly string _project = ValidateProject(project);
    private HttpClient Http => http ?? SourceSupport.SharedHttp;

    public static IAccessTokenProvider CreateTokens(SourceConfig config, Func<string, string> localSecret, HttpClient? http = null,
        CliRunner? runner = null) => config.Auth switch
    {
        GcloudAuth => new GcloudTokenProvider(runner ?? SourceSupport.DefaultRunner),
        ServiceAccountAuth => new GoogleServiceAccountTokenProvider(
            () => localSecret(config.ClientSecretRef ?? throw new UnspokenException("Service account auth needs --key-from <unspoken-secret>.", ExitCode.Usage)),
            http),
        MetadataAuth => new GoogleMetadataTokenProvider(http),
        _ => throw new UnspokenException($"Unknown auth '{config.Auth}' for GCP. Use gcloud, service-account or metadata.", ExitCode.Usage),
    };

    public static string ValidateProject(string project) =>
        ProjectRegex().IsMatch(project) ? project : throw new UnspokenException($"Invalid GCP project id '{project}'.", ExitCode.Usage);

    public string GetSecret(string name, string? version)
    {
        var (id, field) = SourceSupport.SplitField(name);
        if (!SecretIdRegex().IsMatch(id) || (version is not null && version != "latest" && !version.All(char.IsAsciiDigit)))
        {
            throw new UnspokenException($"Invalid GCP secret id or version: {id}", ExitCode.Usage);
        }

        using var doc = Send($"{Api}/projects/{_project}/secrets/{id}/versions/{version ?? "latest"}:access", id);
        var data = doc.RootElement.GetProperty("payload").GetProperty("data").GetString()
                   ?? throw new UnspokenException($"GCP returned no payload for '{id}'.");
        var bytes = Convert.FromBase64String(data);
        try
        {
            return SourceSupport.SelectJsonField(Encoding.UTF8.GetString(bytes), field, id);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        var names = new List<string>();
        string? pageToken = null;
        for (var page = 0; page < 100; page++)
        {
            using var doc = Send($"{Api}/projects/{_project}/secrets?pageSize=250{(pageToken is null ? "" : "&pageToken=" + Uri.EscapeDataString(pageToken))}",
                null);
            if (doc.RootElement.TryGetProperty("secrets", out var secrets))
            {
                foreach (var s in secrets.EnumerateArray())
                {
                    var full = s.GetProperty("name").GetString() ?? "";
                    names.Add(full[(full.LastIndexOf('/') + 1)..]);
                }
            }

            pageToken = doc.RootElement.TryGetProperty("nextPageToken", out var t) && t.GetString() is { Length: > 0 } nt ? nt : null;
            if (pageToken is null)
            {
                break;
            }
        }

        return names;
    }

    private JsonDocument Send(string url, string? secret)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokens.GetToken());
        return SourceSupport.SendJson(Http, request, $"GCP Secret Manager ({_project})", secret,
            "The identity needs the 'Secret Manager Secret Accessor' role (and 'Viewer' for linking all).");
    }

    [GeneratedRegex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$|^[a-z0-9.-]+:[a-z][a-z0-9-]{4,28}[a-z0-9]$")]
    private static partial Regex ProjectRegex();

    [GeneratedRegex("^[A-Za-z0-9_-]{1,255}$")]
    private static partial Regex SecretIdRegex();
}

/// <summary>'gcloud auth print-access-token': convenient, but any process running as you can do the same.</summary>
internal sealed class GcloudTokenProvider(CliRunner runner) : CachedTokenProvider
{
    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        var result = runner("gcloud", ["auth", "print-access-token"], new Dictionary<string, string>());
        var token = result.StdOut.Trim();
        if (result.ExitCode != 0 || token.Length == 0)
        {
            throw new UnspokenException($"gcloud couldn't provide a token ({SourceSupport.Brief(result.StdErr)}). Run 'gcloud auth login'.", ExitCode.Locked);
        }

        return (token, DateTimeOffset.UtcNow.AddMinutes(30));
    }
}

/// <summary>Service account key (JSON) stored as an Unspoken secret; signs a JWT and exchanges it at Google's token endpoint.</summary>
public sealed class GoogleServiceAccountTokenProvider(Func<string> keyJson, HttpClient? http = null, TimeProvider? time = null) : CachedTokenProvider
{
    public const string TokenUri = "https://oauth2.googleapis.com/token";
    private const string Scope = "https://www.googleapis.com/auth/cloud-platform";

    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        string email, pem;
        using (var key = JsonDocument.Parse(keyJson()))
        {
            var root = key.RootElement;
            email = root.TryGetProperty("client_email", out var e) && e.GetString() is { } em ? em
                : throw new UnspokenException("The service account key has no client_email.", ExitCode.Usage);
            pem = root.TryGetProperty("private_key", out var p) && p.GetString() is { } pk ? pk
                : throw new UnspokenException("The service account key has no private_key.", ExitCode.Usage);

            // A tampered key file must not redirect the signed assertion elsewhere.
            if (root.TryGetProperty("token_uri", out var u) && u.GetString() is { } uri && uri != TokenUri)
            {
                throw new UnspokenException($"Unexpected token_uri in the service account key; only {TokenUri} is accepted.", ExitCode.Denied);
            }
        }

        var now = (time ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        var assertion = SignJwt(email, pem, now);
        using var request = new HttpRequestMessage(HttpMethod.Post, TokenUri)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
                ["assertion"] = assertion,
            }),
        };

        try
        {
            using var response = (http ?? SourceSupport.SharedHttp).Send(request);
            if (!response.IsSuccessStatusCode)
            {
                throw new UnspokenException($"Google sign-in with the service account failed (HTTP {(int)response.StatusCode}).", ExitCode.Denied);
            }

            return ParseOAuth(response.Content.ReadAsStream());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UnspokenException("Can't reach Google to sign in.");
        }
    }

    internal static string SignJwt(string email, string pem, long now)
    {
        using var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
        }
        catch (ArgumentException)
        {
            throw new UnspokenException("The service account private_key is not a valid PEM key.", ExitCode.Usage);
        }

        var header = Base64Url(Encoding.UTF8.GetBytes("""{"alg":"RS256","typ":"JWT"}"""));
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("iss", email);
            w.WriteString("scope", Scope);
            w.WriteString("aud", TokenUri);
            w.WriteNumber("iat", now);
            w.WriteNumber("exp", now + 3600);
            w.WriteEndObject();
        }

        var unsigned = header + "." + Base64Url(buffer.ToArray());
        var signature = rsa.SignData(Encoding.ASCII.GetBytes(unsigned), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return unsigned + "." + Base64Url(signature);
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>The attached service account on GCE, Cloud Run, GKE (metadata server).</summary>
internal sealed class GoogleMetadataTokenProvider(HttpClient? http) : CachedTokenProvider
{
    protected override (string Token, DateTimeOffset Expires) Acquire()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token");
        request.Headers.Add("Metadata-Flavor", "Google");
        try
        {
            using var response = (http ?? SourceSupport.SharedHttp).Send(request);
            if (!response.IsSuccessStatusCode)
            {
                throw new UnspokenException($"Metadata server token request failed (HTTP {(int)response.StatusCode}).", ExitCode.Denied);
            }

            return ParseOAuth(response.Content.ReadAsStream());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UnspokenException("No GCP metadata server here (not running on Google Cloud?).", ExitCode.NotFound);
        }
    }
}
