using System.Net;
using System.Text.Json;

using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>Runs a vault CLI (op, bws, aws, gcloud). Credentials go in <c>env</c>, never in arguments.</summary>
public delegate ToolRunner.Result CliRunner(string tool, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env);

public static class SourceSupport
{
    public static readonly HttpClient SharedHttp = new() { Timeout = TimeSpan.FromSeconds(30) };

    public static CliRunner DefaultRunner { get; } = (tool, args, env) => ToolRunner.Run(tool, args, timeout: TimeSpan.FromSeconds(60), env: env);

    /// <summary>Sends a request and maps failures to messages that never include response bodies.</summary>
    public static JsonDocument SendJson(HttpClient http, HttpRequestMessage request, string service, string? secretName, string deniedHint,
        bool notFoundIsEmpty = false)
    {
        HttpResponseMessage response;
        try
        {
            response = http.Send(request);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach {service}: {ex.Message}");
        }
        catch (TaskCanceledException)
        {
            throw new UnspokenException($"Timed out talking to {service}.");
        }

        using (response)
        {
            return response.StatusCode switch
            {
                HttpStatusCode.OK => JsonDocument.Parse(response.Content.ReadAsStream()),
                HttpStatusCode.NotFound when notFoundIsEmpty => JsonDocument.Parse("{}"),
                HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => throw new UnspokenException(
                    $"{service} denied access ({(int)response.StatusCode}). {deniedHint}", ExitCode.Denied),
                HttpStatusCode.NotFound => throw new UnspokenException(
                    secretName is null ? $"Not found in {service}." : $"Secret '{secretName}' not found in {service}.", ExitCode.NotFound),
                _ => throw new UnspokenException($"{service} returned HTTP {(int)response.StatusCode}."),
            };
        }
    }

    /// <summary>"name#field" -> (name, field).</summary>
    public static (string Name, string? Field) SplitField(string reference)
    {
        var hash = reference.LastIndexOf('#');
        return hash <= 0 || hash == reference.Length - 1 ? (reference, null) : (reference[..hash], reference[(hash + 1)..]);
    }

    /// <summary>Picks one field from a JSON-object secret ("db#password"); returns plain values unchanged.</summary>
    public static string SelectJsonField(string raw, string? field, string label)
    {
        if (field is null)
        {
            return raw;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(field, out var value))
            {
                return value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText();
            }
        }
        catch (JsonException)
        {
            // Not JSON: fall through.
        }

        throw new UnspokenException($"'{label}' has no JSON field '{field}'.", ExitCode.NotFound);
    }

    /// <summary>First line of a CLI's stderr, shortened. CLIs print errors there, never secret values.</summary>
    public static string Brief(string stderr)
    {
        var line = stderr.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
        return line.Length > 200 ? line[..200] + "..." : line;
    }

    public static void RejectControlChars(string value, string what)
    {
        if (value.Length == 0 || value.Any(char.IsControl))
        {
            throw new UnspokenException($"Invalid {what}.", ExitCode.Usage);
        }
    }

    /// <summary>https only, except plain http to this machine (local dev servers).</summary>
    public static string NormalizeAddress(string address, string what)
    {
        if (!Uri.TryCreate(address.Trim(), UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo) ||
            !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
        {
            throw new UnspokenException($"{what} must be an https:// URL (http:// only for localhost).", ExitCode.Usage);
        }

        return uri.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
    }
}

/// <summary>A token that never expires on our side (e.g. a HashiCorp Vault token stored in Unspoken).</summary>
public sealed class StaticTokenProvider(Func<string> token) : IAccessTokenProvider
{
    public string GetToken() => token();
}
