using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using Unspoken.Core;

namespace Unspoken.Sources;

public sealed record AwsCredentials(string AccessKeyId, string SecretAccessKey, string? SessionToken = null, DateTimeOffset? Expires = null);

/// <summary>
/// AWS Secrets Manager over its JSON API, signed with SigV4 (no AWS SDK). References are the secret name or ARN;
/// "name#key" picks one key of a JSON secret. Versions are version ids or stages (AWSCURRENT, AWSPREVIOUS).
/// </summary>
public sealed partial class AwsSecretsManagerSource(string region, Func<AwsCredentials> credentials, HttpClient? http = null,
    TimeProvider? time = null) : ISecretSource
{
    public const string AwsCliAuth = "aws-cli";
    public const string AccessKeyAuth = "access-key";
    private const string Service = "secretsmanager";

    private readonly string _region = ValidateRegion(region);
    private HttpClient Http => http ?? SourceSupport.SharedHttp;

    public string Host => $"secretsmanager.{_region}.{(_region.StartsWith("cn-", StringComparison.Ordinal) ? "amazonaws.com.cn" : "amazonaws.com")}";

    public static Func<AwsCredentials> CreateCredentials(SourceConfig config, Func<string, string> localSecret, CliRunner? runner = null) =>
        config.Auth switch
        {
            AccessKeyAuth => () => new AwsCredentials(
                config.ClientId ?? throw new UnspokenException("Access key auth needs --access-key-id.", ExitCode.Usage),
                localSecret(config.ClientSecretRef ?? throw new UnspokenException("Access key auth needs --secret-key-from.", ExitCode.Usage))),
            AwsCliAuth => new AwsCliCredentials(config.Profile, runner ?? SourceSupport.DefaultRunner).Get,
            _ => throw new UnspokenException($"Unknown auth '{config.Auth}' for AWS. Use aws-cli or access-key.", ExitCode.Usage),
        };

    public static string ValidateRegion(string region) =>
        RegionRegex().IsMatch(region) ? region : throw new UnspokenException($"Invalid AWS region '{region}' (e.g. eu-west-1).", ExitCode.Usage);

    public string GetSecret(string name, string? version)
    {
        var (id, field) = SourceSupport.SplitField(name);
        if (!SecretIdRegex().IsMatch(id) || (version is not null && !VersionRegex().IsMatch(version)))
        {
            throw new UnspokenException($"Invalid AWS secret name or version: {id}", ExitCode.Usage);
        }

        using var doc = Call("GetSecretValue", w =>
        {
            w.WriteString("SecretId", id);
            if (version is not null)
            {
                w.WriteString(version.StartsWith("AWS", StringComparison.Ordinal) || !version.Contains('-', StringComparison.Ordinal) ? "VersionStage" : "VersionId",
                    version);
            }
        }, id);

        var raw = doc.RootElement.TryGetProperty("SecretString", out var s) && s.GetString() is { } str
            ? str
            : throw new UnspokenException($"'{id}' is a binary secret; only text secrets can be injected.", ExitCode.Usage);
        return SourceSupport.SelectJsonField(raw, field, id);
    }

    public IReadOnlyList<string> ListSecretNames()
    {
        var names = new List<string>();
        string? next = null;
        for (var page = 0; page < 100; page++)
        {
            var token = next;
            using var doc = Call("ListSecrets", w =>
            {
                w.WriteNumber("MaxResults", 100);
                if (token is not null)
                {
                    w.WriteString("NextToken", token);
                }
            }, null);

            foreach (var item in doc.RootElement.GetProperty("SecretList").EnumerateArray())
            {
                if (item.TryGetProperty("Name", out var n) && n.GetString() is { } name)
                {
                    names.Add(name);
                }
            }

            next = doc.RootElement.TryGetProperty("NextToken", out var t) && t.GetString() is { Length: > 0 } nt ? nt : null;
            if (next is null)
            {
                break;
            }
        }

        return names;
    }

    private JsonDocument Call(string action, Action<Utf8JsonWriter> body, string? secret)
    {
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            body(w);
            w.WriteEndObject();
        }

        var payload = buffer.ToArray();
        var creds = credentials();
        var now = (time ?? TimeProvider.System).GetUtcNow();
        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["content-type"] = "application/x-amz-json-1.1",
            ["host"] = Host,
            ["x-amz-date"] = now.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture),
            ["x-amz-target"] = $"secretsmanager.{action}",
        };
        if (creds.SessionToken is not null)
        {
            headers["x-amz-security-token"] = creds.SessionToken;
        }

        var authorization = AwsSigV4.Authorization("POST", "/", "", headers, payload, _region, Service, now, creds);
        using var request = new HttpRequestMessage(HttpMethod.Post, $"https://{Host}/") { Content = new ByteArrayContent(payload) };
        request.Content.Headers.TryAddWithoutValidation("Content-Type", headers["content-type"]);
        foreach (var (key, value) in headers.Where(h => h.Key is not ("content-type" or "host")))
        {
            request.Headers.TryAddWithoutValidation(key, value);
        }

        request.Headers.TryAddWithoutValidation("Authorization", authorization);

        HttpResponseMessage response;
        try
        {
            response = Http.Send(request);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach {Host}: {ex.Message}");
        }
        catch (TaskCanceledException)
        {
            throw new UnspokenException($"Timed out talking to {Host}.");
        }

        using (response)
        {
            if (response.StatusCode == HttpStatusCode.OK)
            {
                return JsonDocument.Parse(response.Content.ReadAsStream());
            }

            var type = ErrorType(response);
            throw type switch
            {
                "ResourceNotFoundException" => new UnspokenException(
                    secret is null ? "Not found in AWS Secrets Manager." : $"Secret '{secret}' not found in AWS Secrets Manager ({_region}).", ExitCode.NotFound),
                "AccessDeniedException" or "UnrecognizedClientException" or "InvalidSignatureException" or "ExpiredTokenException"
                    or "IncompleteSignature" or "MissingAuthenticationToken" => new UnspokenException(
                    $"AWS denied access ({type}). The identity needs secretsmanager:GetSecretValue (and ListSecrets for linking all).", ExitCode.Denied),
                _ => new UnspokenException($"AWS Secrets Manager returned HTTP {(int)response.StatusCode}{(type is null ? "" : $" ({type})")}."),
            };
        }
    }

    /// <summary>Only the error type name ("ResourceNotFoundException"), never the message body.</summary>
    private static string? ErrorType(HttpResponseMessage response)
    {
        try
        {
            using var doc = JsonDocument.Parse(response.Content.ReadAsStream());
            var type = doc.RootElement.TryGetProperty("__type", out var t) ? t.GetString() : null;
            return type is null ? null : type[(type.LastIndexOf('#') + 1)..];
        }
        catch (JsonException)
        {
            return null;
        }
    }

    [GeneratedRegex("^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$")]
    private static partial Regex RegionRegex();

    [GeneratedRegex("^[A-Za-z0-9/_+=.@:-]{1,2048}$")]
    private static partial Regex SecretIdRegex();

    [GeneratedRegex("^[A-Za-z0-9_-]{1,64}$")]
    private static partial Regex VersionRegex();
}

/// <summary>AWS Signature Version 4.</summary>
public static class AwsSigV4
{
    /// <param name="headers">Lower-case header names, including host and x-amz-date.</param>
    public static string Authorization(string method, string path, string canonicalQuery, SortedDictionary<string, string> headers,
        ReadOnlySpan<byte> payload, string region, string service, DateTimeOffset now, AwsCredentials creds)
    {
        var date = now.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var amzDate = now.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var signedHeaders = string.Join(';', headers.Keys);
        var canonical = new StringBuilder()
            .Append(method).Append('\n')
            .Append(path).Append('\n')
            .Append(canonicalQuery).Append('\n');
        foreach (var (name, value) in headers)
        {
            canonical.Append(name).Append(':').Append(value.Trim()).Append('\n');
        }

        canonical.Append('\n').Append(signedHeaders).Append('\n').Append(Hex(SHA256.HashData(payload)));

        var scope = $"{date}/{region}/{service}/aws4_request";
        var toSign = $"AWS4-HMAC-SHA256\n{amzDate}\n{scope}\n{Hex(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())))}";

        var key = HMACSHA256.HashData(Encoding.UTF8.GetBytes("AWS4" + creds.SecretAccessKey), Encoding.UTF8.GetBytes(date));
        foreach (var part in new[] { region, service, "aws4_request" })
        {
            key = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(part));
        }

        var signature = Hex(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(toSign)));
        CryptographicOperations.ZeroMemory(key);
        return $"AWS4-HMAC-SHA256 Credential={creds.AccessKeyId}/{scope}, SignedHeaders={signedHeaders}, Signature={signature}";
    }

    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
}

/// <summary>Uses 'aws configure export-credentials' (AWS CLI v2): SSO, profiles, roles. Any process running as you can do the same.</summary>
internal sealed class AwsCliCredentials(string? profile, CliRunner runner)
{
    private AwsCredentials? _cached;

    public AwsCredentials Get()
    {
        if (_cached is { } c && (c.Expires is null || c.Expires > DateTimeOffset.UtcNow.AddMinutes(5)))
        {
            return c;
        }

        var args = new List<string> { "configure", "export-credentials", "--format", "process" };
        if (profile is not null)
        {
            args.AddRange(["--profile", profile]);
        }

        var result = runner("aws", args, new Dictionary<string, string>());
        if (result.ExitCode != 0)
        {
            throw new UnspokenException($"AWS CLI couldn't provide credentials ({SourceSupport.Brief(result.StdErr)}). Run 'aws sso login' or 'aws configure'.",
                ExitCode.Locked);
        }

        using var doc = JsonDocument.Parse(result.StdOut);
        var root = doc.RootElement;
        DateTimeOffset? expires = root.TryGetProperty("Expiration", out var e) && e.GetString() is { } s &&
                                  DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var exp)
            ? exp
            : null;
        _cached = new AwsCredentials(
            root.GetProperty("AccessKeyId").GetString() ?? "",
            root.GetProperty("SecretAccessKey").GetString() ?? "",
            root.TryGetProperty("SessionToken", out var t) ? t.GetString() : null,
            expires);
        return _cached;
    }
}
