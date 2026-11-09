using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Unspoken.Core;

/// <summary>Host patterns a secret may be sent to: "api.example.com", "*.example.com" (subdomains only), "host:8443".</summary>
public static partial class HostPattern
{
    public static string Normalize(string pattern)
    {
        var p = pattern.Trim().ToLowerInvariant();
        if (p.StartsWith("https://", StringComparison.Ordinal))
        {
            p = p[8..];
        }

        p = p.TrimEnd('/');
        return PatternRegex().IsMatch(p)
            ? p
            : throw new UnspokenException(
                $"Invalid host '{pattern}'. Use e.g. api.example.com, *.example.com or localhost:5001.", ExitCode.Usage);
    }

    /// <summary>A pattern without a port only matches the scheme's default port.</summary>
    public static bool Matches(string pattern, Uri destination)
    {
        var colon = pattern.LastIndexOf(':');
        var host = colon > 0 ? pattern[..colon] : pattern;
        var portOk = colon > 0
            ? int.TryParse(pattern[(colon + 1)..], out var port) && port == destination.Port
            : destination.IsDefaultPort;
        var target = destination.Host.ToLowerInvariant();
        var hostOk = host.StartsWith("*.", StringComparison.Ordinal)
            ? target.EndsWith(host[1..], StringComparison.Ordinal) && target.Length > host.Length - 1
            : target == host;
        return portOk && hostOk;
    }

    public static bool IsLoopback(string host) => host is "localhost" or "127.0.0.1" or "[::1]" or "::1";

    [GeneratedRegex(@"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$")]
    private static partial Regex PatternRegex();
}

public sealed record HttpAuth(string Type, string Secret, string? Username = null, string? Header = null);

/// <summary>An HTTP request described by an agent, with {{secret:NAME}} placeholders instead of values.</summary>
public sealed class BrokeredRequest
{
    public required string Method { get; init; }
    public required string Url { get; init; }
    public IReadOnlyDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>();
    public string? Body { get; init; }

    /// <summary>JSON body; placeholders inside string values are filled in with proper JSON escaping.</summary>
    public JsonNode? Json { get; init; }

    public HttpAuth? Auth { get; init; }
}

public sealed record BrokeredResponse(int Status, string Reason, IReadOnlyList<KeyValuePair<string, string>> Headers, string Body,
    bool Truncated);

/// <summary>
/// Makes HTTP calls on an agent's behalf so that no agent-controlled process ever holds the secret. Secrets can only go
/// to hosts they are bound to; placeholders are never allowed in scheme/host/port (that could leak via DNS); redirects
/// are not followed; responses are redacted.
/// </summary>
public static partial class HttpBroker
{
    public const int MaxBodyChars = 64_000;
    private static readonly string[] Methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

    public static IReadOnlyList<string> ReferencedSecrets(BrokeredRequest request)
    {
        var names = new List<string>();
        void Scan(string? text)
        {
            if (text is null)
            {
                return;
            }

            foreach (Match m in PlaceholderRegex().Matches(text))
            {
                names.Add(m.Groups[1].Value);
            }
        }

        Scan(request.Url);
        foreach (var (name, value) in request.Headers)
        {
            Scan(name);
            Scan(value);
        }

        Scan(request.Body);
        ScanJson(request.Json, Scan);
        if (request.Auth is { } auth)
        {
            names.Add(auth.Secret);
        }

        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Validates the destination of a URL template (https only, plain http only to loopback; literal authority).</summary>
    public static Uri ParseDestination(string urlTemplate)
    {
        var schemeEnd = urlTemplate.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0)
        {
            throw new UnspokenException("The URL must be absolute, e.g. https://api.example.com/v1/items.", ExitCode.Usage);
        }

        var rest = urlTemplate[(schemeEnd + 3)..];
        var authorityEnd = rest.IndexOfAny(['/', '?', '#']);
        var authority = authorityEnd < 0 ? rest : rest[..authorityEnd];
        if (urlTemplate[..schemeEnd].Contains("{{", StringComparison.Ordinal) || authority.Contains("{{", StringComparison.Ordinal)
            || authority.Contains('@', StringComparison.Ordinal))
        {
            throw new UnspokenException(
                "Secrets (and user:password@) are not allowed in the URL's scheme, host or port. Put them in headers, query or body.",
                ExitCode.Usage);
        }

        if (!Uri.TryCreate(urlTemplate.Replace("{{", "%7B%7B", StringComparison.Ordinal).Replace("}}", "%7D%7D", StringComparison.Ordinal),
                UriKind.Absolute, out var uri))
        {
            throw new UnspokenException($"Invalid URL: {urlTemplate}", ExitCode.Usage);
        }

        var https = uri.Scheme == Uri.UriSchemeHttps;
        var loopbackHttp = uri.Scheme == Uri.UriSchemeHttp && HostPattern.IsLoopback(uri.Host);
        return https || loopbackHttp
            ? uri
            : throw new UnspokenException("Only https URLs are allowed (plain http only to localhost).", ExitCode.Denied);
    }

    /// <summary>The path of a URL template without query string (for the audit log; placeholders stay unresolved).</summary>
    public static string TemplatePath(string urlTemplate)
    {
        var schemeEnd = urlTemplate.IndexOf("://", StringComparison.Ordinal);
        var rest = schemeEnd < 0 ? urlTemplate : urlTemplate[(schemeEnd + 3)..];
        var slash = rest.IndexOf('/');
        if (slash < 0)
        {
            return "/";
        }

        var path = rest[slash..];
        var cut = path.IndexOfAny(['?', '#']);
        return cut < 0 ? path : path[..cut];
    }

    public static void CheckBindings(Uri destination, IEnumerable<(string Name, IReadOnlyList<string> Hosts)> secrets)
    {
        var hostPort = destination.IsDefaultPort ? destination.Host : $"{destination.Host}:{destination.Port}";
        foreach (var (name, hosts) in secrets)
        {
            if (hosts.Count == 0)
            {
                throw new UnspokenException(
                    $"'{name}' isn't allowed to be sent to any host yet. Ask the user to run 'unspoken allow-host {name} {hostPort}' " +
                    "in their own terminal if that is the right destination.",
                    ExitCode.Denied);
            }

            if (!hosts.Any(p => HostPattern.Matches(p, destination)))
            {
                throw new UnspokenException(
                    $"'{name}' may only be sent to {string.Join(", ", hosts)}, not {hostPort}. If {hostPort} is legitimate, ask the user " +
                    $"to run 'unspoken allow-host {name} {hostPort}'.",
                    ExitCode.Denied);
            }
        }
    }

    /// <summary>Builds the real request with secret values filled in. Only Unspoken ever holds this message.</summary>
    public static HttpRequestMessage Build(BrokeredRequest request, IReadOnlyDictionary<string, string> values)
    {
        var method = request.Method.ToUpperInvariant();
        if (!Methods.Contains(method))
        {
            throw new UnspokenException($"Unsupported method {request.Method}. Use {string.Join(", ", Methods)}.", ExitCode.Usage);
        }

        string Fill(string text, Func<string, string> encode) =>
            PlaceholderRegex().Replace(text, m => encode(values.TryGetValue(m.Groups[1].Value, out var v)
                ? v
                : throw new UnspokenException($"No value for {m.Value}.")));

        var destination = ParseDestination(request.Url);
        var message = new HttpRequestMessage(new HttpMethod(method), Fill(request.Url, Uri.EscapeDataString));
        if (!string.Equals(message.RequestUri!.Host, destination.Host, StringComparison.OrdinalIgnoreCase) || message.RequestUri.Port != destination.Port)
        {
            throw new UnspokenException("The destination changed after filling in secrets; refusing.", ExitCode.Denied);
        }

        if (request.Json is not null)
        {
            message.Content = new StringContent(Serialize(FillJson(request.Json, s => Fill(s, v => v))), Encoding.UTF8, "application/json");
        }
        else if (request.Body is not null)
        {
            message.Content = new StringContent(Fill(request.Body, v => v), Encoding.UTF8);
            message.Content.Headers.ContentType = null;
        }

        foreach (var (name, rawValue) in request.Headers)
        {
            if (name.Equals("host", StringComparison.OrdinalIgnoreCase) || name.Equals("content-length", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var value = Fill(rawValue, v => v);
            if (value.Contains('\r', StringComparison.Ordinal) || value.Contains('\n', StringComparison.Ordinal))
            {
                throw new UnspokenException($"Header '{name}' contains a line break; refusing.", ExitCode.Usage);
            }

            if (name.Equals("content-type", StringComparison.OrdinalIgnoreCase))
            {
                message.Content ??= new StringContent("");
                message.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(value);
            }
            else if (!message.Headers.TryAddWithoutValidation(name, value))
            {
                message.Content?.Headers.TryAddWithoutValidation(name, value);
            }
        }

        if (request.Auth is { } auth)
        {
            var secret = values[auth.Secret];
            switch (auth.Type.ToLowerInvariant())
            {
                case "bearer":
                    message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
                    break;
                case "basic":
                    message.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                        Convert.ToBase64String(Encoding.UTF8.GetBytes($"{auth.Username ?? ""}:{secret}")));
                    break;
                case "header":
                    message.Headers.TryAddWithoutValidation(
                        auth.Header ?? throw new UnspokenException("auth type 'header' needs a header name.", ExitCode.Usage), secret);
                    break;
                default:
                    throw new UnspokenException("auth.type must be bearer, basic or header.", ExitCode.Usage);
            }
        }

        return message;
    }

    /// <summary>Sends without following redirects and returns a redacted, size-limited response.</summary>
    public static async Task<BrokeredResponse> SendAsync(HttpMessageHandler? handler, HttpRequestMessage request,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var client = handler is null
            ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            : new HttpClient(handler, disposeHandler: false);
        client.Timeout = Timeout.InfiniteTimeSpan;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Request failed: {StreamRedactor.Redact(ex.Message, redactions)}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UnspokenException($"Request timed out after {(int)timeout.TotalSeconds}s.");
        }

        using (response)
        {
            var headers = response.Headers.Concat(response.Content.Headers)
                .Select(h => new KeyValuePair<string, string>(h.Key,
                    h.Key.Equals("set-cookie", StringComparison.OrdinalIgnoreCase)
                        ? "[cookie hidden]"
                        : StreamRedactor.Redact(string.Join(", ", h.Value), redactions)))
                .ToList();

            var mediaType = response.Content.Headers.ContentType?.MediaType ?? "";
            string body;
            var truncated = false;
            if (request.Method == HttpMethod.Head)
            {
                body = "";
            }
            else if (IsText(mediaType))
            {
                using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false), Encoding.UTF8);
                var buffer = new char[MaxBodyChars + 1];
                var read = await reader.ReadBlockAsync(buffer.AsMemory(), cts.Token).ConfigureAwait(false);
                truncated = read > MaxBodyChars;
                body = StreamRedactor.Redact(new string(buffer, 0, Math.Min(read, MaxBodyChars)), redactions);
            }
            else
            {
                var length = response.Content.Headers.ContentLength?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown";
                body = $"[{length} bytes of {mediaType} not shown]";
            }

            return new BrokeredResponse((int)response.StatusCode, response.ReasonPhrase ?? "", headers, body, truncated);
        }
    }

    private static bool IsText(string mediaType) =>
        mediaType.Length == 0 || mediaType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
        || mediaType.Contains("json", StringComparison.OrdinalIgnoreCase) || mediaType.Contains("xml", StringComparison.OrdinalIgnoreCase)
        || mediaType.Contains("javascript", StringComparison.OrdinalIgnoreCase)
        || mediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);

    private static void ScanJson(JsonNode? node, Action<string> scan)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (_, v) in o)
                {
                    ScanJson(v, scan);
                }

                break;
            case JsonArray a:
                foreach (var v in a)
                {
                    ScanJson(v, scan);
                }

                break;
            case JsonValue v when v.TryGetValue<string>(out var s):
                scan(s);
                break;
        }
    }

    private static JsonNode? FillJson(JsonNode? node, Func<string, string> fill) => node switch
    {
        JsonObject o => new JsonObject(o.Select(kv => new KeyValuePair<string, JsonNode?>(kv.Key, FillJson(kv.Value, fill)))),
        JsonArray a => new JsonArray(a.Select(v => FillJson(v, fill)).ToArray()),
        JsonValue v when v.TryGetValue<string>(out var s) => JsonValue.Create(fill(s)),
        _ => node?.DeepClone(),
    };

    private static string Serialize(JsonNode? node)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            if (node is null)
            {
                writer.WriteNullValue();
            }
            else
            {
                node.WriteTo(writer);
            }
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    /// <summary>Replaces {{secret:NAME}} placeholders using <paramref name="value"/> (no encoding).</summary>
    public static string FillPlaceholders(string text, Func<string, string> value) =>
        PlaceholderRegex().Replace(text, m => value(m.Groups[1].Value));

    [GeneratedRegex(@"\{\{secret:([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\}\}")]
    private static partial Regex PlaceholderRegex();
}
