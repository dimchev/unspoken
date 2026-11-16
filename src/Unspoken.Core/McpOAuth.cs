using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Unspoken.Core;

/// <summary>OAuth sign-in state of a remote gateway server. Tokens themselves are vault secrets (masked like any other).</summary>
public sealed class DownstreamOAuth
{
    public string AuthorizationEndpoint { get; set; } = "";
    public string TokenEndpoint { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string? Scope { get; set; }

    /// <summary>Loopback port registered as the redirect URI (http://127.0.0.1:PORT/callback).</summary>
    public int RedirectPort { get; set; }

    public DateTimeOffset? ExpiresAt { get; set; }

    public static string AccessSecret(string server) => $"{server}-oauth-access";

    public static string RefreshSecret(string server) => $"{server}-oauth-refresh";
}

public sealed record OAuthTokens(string AccessToken, string? RefreshToken, DateTimeOffset? ExpiresAt);

/// <summary>
/// MCP authorization (2025-06-18): protected-resource metadata (RFC 9728) names the authorization server, whose metadata
/// (RFC 8414) gives the endpoints; dynamic client registration (RFC 7591) if no client id is given; authorization code
/// with PKCE S256 and a resource indicator (RFC 8707) through the user's browser and a 127.0.0.1 redirect; refresh tokens.
/// </summary>
public static class McpOAuth
{
    public static readonly HttpClient DefaultHttp = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(30),
    };

    private static readonly TimeSpan SignInTimeout = TimeSpan.FromMinutes(5);

    /// <summary>Finds the endpoints and registers a client if needed (the redirect port is chosen here and kept).</summary>
    public static async Task<DownstreamOAuth> DiscoverAsync(HttpClient http, Uri server, string? clientId, string? scope, CancellationToken ct)
    {
        var resource = await GetJsonAsync(http, ProtectedResourceMetadata(server), ct).ConfigureAwait(false)
                       ?? await GetJsonAsync(http, new Uri(server, "/.well-known/oauth-protected-resource"), ct).ConfigureAwait(false);
        var issuer = resource?["authorization_servers"] is JsonArray servers && servers.Count > 0 && servers[0] is JsonValue v &&
                     v.TryGetValue<string>(out var s) ? new Uri(s) : new Uri(server.GetLeftPart(UriPartial.Authority));
        RequireSecure(issuer, "authorization server");

        var metadata = await GetJsonAsync(http, WellKnown(issuer, "oauth-authorization-server"), ct).ConfigureAwait(false)
                       ?? await GetJsonAsync(http, WellKnown(issuer, "openid-configuration"), ct).ConfigureAwait(false)
                       ?? throw new UnspokenException($"{issuer} publishes no OAuth metadata, so Unspoken can't sign in to it.");
        var authorize = Endpoint(metadata, "authorization_endpoint");
        var token = Endpoint(metadata, "token_endpoint");
        if (metadata["code_challenge_methods_supported"] is JsonArray methods && !methods.Any(m => m?.ToString() == "S256"))
        {
            throw new UnspokenException($"{issuer} doesn't support PKCE (S256), which Unspoken requires.");
        }

        var port = FreePort();
        var oauth = new DownstreamOAuth
        {
            AuthorizationEndpoint = authorize.ToString(), TokenEndpoint = token.ToString(), RedirectPort = port,
            Scope = scope ?? (resource?["scopes_supported"] is JsonArray scopes ? string.Join(' ', scopes.Select(x => x?.ToString())) : null),
        };

        if (clientId is not null)
        {
            oauth.ClientId = clientId;
            return oauth;
        }

        var registration = metadata["registration_endpoint"] is not null
            ? Endpoint(metadata, "registration_endpoint")
            : throw new UnspokenException($"{issuer} doesn't allow automatic registration. Register an app there and pass --client-id.");
        using var request = new HttpRequestMessage(HttpMethod.Post, registration)
        {
            Content = new StringContent(new JsonObject
            {
                ["client_name"] = "Unspoken gateway",
                ["redirect_uris"] = new JsonArray(RedirectUri(port)),
                ["grant_types"] = new JsonArray("authorization_code", "refresh_token"),
                ["response_types"] = new JsonArray("code"),
                ["token_endpoint_auth_method"] = "none",
            }.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
        var body = await ReadJsonAsync(response, ct).ConfigureAwait(false);
        oauth.ClientId = response.IsSuccessStatusCode && body?["client_id"] is JsonValue id && id.TryGetValue<string>(out var cid)
            ? cid
            : throw new UnspokenException($"{issuer} refused the client registration (HTTP {(int)response.StatusCode}).");
        return oauth;
    }

    /// <summary>Authorization code + PKCE through the browser; <paramref name="openBrowser"/> shows the sign-in page.</summary>
    public static async Task<OAuthTokens> SignInAsync(HttpClient http, DownstreamOAuth oauth, Uri resource, Func<Uri, Task> openBrowser,
        CancellationToken ct)
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var state = Base64Url(RandomNumberGenerator.GetBytes(16));
        var query = new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = oauth.ClientId, ["redirect_uri"] = RedirectUri(oauth.RedirectPort),
            ["code_challenge"] = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["code_challenge_method"] = "S256",
            ["state"] = state, ["resource"] = resource.ToString(), ["scope"] = oauth.Scope,
        };
        var url = new Uri(oauth.AuthorizationEndpoint + (oauth.AuthorizationEndpoint.Contains('?') ? "&" : "?") +
                          string.Join('&', query.Where(q => !string.IsNullOrEmpty(q.Value)).Select(q => $"{q.Key}={Uri.EscapeDataString(q.Value!)}")));

        using var listener = new TcpListener(IPAddress.Loopback, oauth.RedirectPort);
        try
        {
            listener.Start();
        }
        catch (SocketException)
        {
            throw new UnspokenException($"Port {oauth.RedirectPort} (the registered sign-in callback) is in use. Close what uses it and retry.");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(SignInTimeout);
        var callback = WaitForCallbackAsync(listener, state, timeout.Token);
        await openBrowser(url).ConfigureAwait(false);
        string code;
        try
        {
            code = await callback.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new UnspokenException("Sign-in wasn't completed within 5 minutes.");
        }

        return await TokenRequestAsync(http, oauth, new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = RedirectUri(oauth.RedirectPort),
            ["client_id"] = oauth.ClientId, ["code_verifier"] = verifier, ["resource"] = resource.ToString(),
        }, ct).ConfigureAwait(false);
    }

    public static Task<OAuthTokens> RefreshAsync(HttpClient http, DownstreamOAuth oauth, string refreshToken, Uri resource, CancellationToken ct) =>
        TokenRequestAsync(http, oauth, new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken, ["client_id"] = oauth.ClientId, ["resource"] = resource.ToString(),
        }, ct);

    public static string RedirectUri(int port) => $"http://127.0.0.1:{port}/callback";

    /// <summary>RFC 9728: /.well-known/oauth-protected-resource inserted before the resource's path.</summary>
    internal static Uri ProtectedResourceMetadata(Uri server) =>
        new($"{server.GetLeftPart(UriPartial.Authority)}/.well-known/oauth-protected-resource{server.AbsolutePath.TrimEnd('/')}");

    private static Uri WellKnown(Uri issuer, string name) =>
        new($"{issuer.GetLeftPart(UriPartial.Authority)}/.well-known/{name}{issuer.AbsolutePath.TrimEnd('/')}");

    private static async Task<OAuthTokens> TokenRequestAsync(HttpClient http, DownstreamOAuth oauth, Dictionary<string, string> form, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, oauth.TokenEndpoint) { Content = new FormUrlEncodedContent(form) };
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
        var body = await ReadJsonAsync(response, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode || body?["access_token"] is not JsonValue a || !a.TryGetValue<string>(out var access) || access.Length == 0)
        {
            var error = body?["error"] is JsonValue e && e.TryGetValue<string>(out var es) ? es : $"HTTP {(int)response.StatusCode}";
            throw new UnspokenException($"The sign-in server refused the token request ({error}).");
        }

        var refresh = body["refresh_token"] is JsonValue r && r.TryGetValue<string>(out var rs) ? rs : null;
        DateTimeOffset? expires = body["expires_in"] is JsonValue x && x.TryGetValue<double>(out var seconds) && seconds > 0
            ? DateTimeOffset.UtcNow.AddSeconds(seconds)
            : null;
        return new OAuthTokens(access, refresh, expires);
    }

    private static async Task<string> WaitForCallbackAsync(TcpListener listener, string state, CancellationToken ct)
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            var stream = client.GetStream();
            var buffer = new byte[8192];
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            var line = Encoding.ASCII.GetString(buffer, 0, read).Split("\r\n", 2)[0].Split(' ');
            var target = line.Length >= 2 ? line[1] : "";
            var parameters = target.Contains('?')
                ? target[(target.IndexOf('?') + 1)..].Split('&').Select(p => p.Split('=', 2))
                    .Where(p => p.Length == 2).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')))
                : [];
            if (!target.StartsWith("/callback", StringComparison.Ordinal) || parameters.GetValueOrDefault("state") != state)
            {
                await ReplyAsync(stream, 400, "This isn't the sign-in Unspoken is waiting for.", ct).ConfigureAwait(false);
                continue;
            }

            if (parameters.GetValueOrDefault("code") is { Length: > 0 } code)
            {
                await ReplyAsync(stream, 200, "Signed in. You can close this tab and return to your terminal.", ct).ConfigureAwait(false);
                return code;
            }

            var error = parameters.GetValueOrDefault("error") ?? "no code";
            await ReplyAsync(stream, 400, "Sign-in failed. Check your terminal.", ct).ConfigureAwait(false);
            throw new UnspokenException($"Sign-in failed: {error}.");
        }
    }

    private static Task ReplyAsync(Stream stream, int status, string text, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes($"<!doctype html><meta charset=utf-8><title>Unspoken</title><p>{WebUtility.HtmlEncode(text)}</p>");
        byte[] response = [.. Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {(status == 200 ? "OK" : "Bad Request")}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {body.Length}\r\n" +
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n"), .. body];
        return stream.WriteAsync(response, ct).AsTask();
    }

    private static async Task<JsonObject?> GetJsonAsync(HttpClient http, Uri url, CancellationToken ct)
    {
        try
        {
            using var response = await http.GetAsync(url, ct).ConfigureAwait(false);
            return response.IsSuccessStatusCode ? await ReadJsonAsync(response, ct).ConfigureAwait(false) : null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
    }

    private static async Task<JsonObject?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false)) as JsonObject;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            return null;
        }
    }

    private static Uri Endpoint(JsonObject metadata, string name)
    {
        var url = metadata[name] is JsonValue v && v.TryGetValue<string>(out var s) && Uri.TryCreate(s, UriKind.Absolute, out var u)
            ? u
            : throw new UnspokenException($"The sign-in server's metadata has no valid {name}.");
        RequireSecure(url, name);
        return url;
    }

    private static void RequireSecure(Uri url, string what)
    {
        if (url.Scheme != Uri.UriSchemeHttps && !(url.Scheme == Uri.UriSchemeHttp && HostPattern.IsLoopback(url.Host)))
        {
            throw new UnspokenException($"The {what} ({url}) isn't https.");
        }
    }

    private static int FreePort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        return ((IPEndPoint)probe.LocalEndpoint).Port;
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
