using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>An MCP server's protected-resource metadata plus an OAuth authorization server with registration, PKCE and refresh.</summary>
internal sealed class FakeAuthServer : HttpMessageHandler
{
    public string? Challenge { get; set; }
    public List<Dictionary<string, string>> TokenRequests { get; } = [];
    public bool Registered { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var url = request.RequestUri!.ToString();
        static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

        switch (url)
        {
            case "https://mcp.example.com/.well-known/oauth-protected-resource/mcp":
                return Json("""{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"],"scopes_supported":["read","write"]}""");
            case "https://auth.example.com/.well-known/oauth-authorization-server":
                return Json("""
                    {"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/authorize",
                     "token_endpoint":"https://auth.example.com/token","registration_endpoint":"https://auth.example.com/register",
                     "code_challenge_methods_supported":["S256"]}
                    """);
            case "https://auth.example.com/register":
                var registration = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!;
                Registered = registration["token_endpoint_auth_method"]!.GetValue<string>() == "none" &&
                             registration["redirect_uris"]![0]!.GetValue<string>().StartsWith("http://127.0.0.1:", StringComparison.Ordinal);
                return Json("""{"client_id":"client-123"}""", HttpStatusCode.Created);
            case "https://auth.example.com/token":
                var form = (await request.Content!.ReadAsStringAsync(cancellationToken)).Split('&').Select(p => p.Split('=', 2))
                    .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
                TokenRequests.Add(form);
                if (form["grant_type"] == "authorization_code")
                {
                    var verified = form["code"] == "code-xyz" && Challenge is not null &&
                                   Challenge == Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"])));
                    return verified
                        ? Json("""{"access_token":"access-1-abcdef","refresh_token":"refresh-1-abcdef","expires_in":3600,"token_type":"Bearer"}""")
                        : Json("""{"error":"invalid_grant"}""", HttpStatusCode.BadRequest);
                }

                return form["refresh_token"] == "refresh-1-abcdef"
                    ? Json("""{"access_token":"access-2-abcdef","refresh_token":"refresh-2-abcdef","expires_in":3600}""")
                    : Json("""{"error":"invalid_grant"}""", HttpStatusCode.BadRequest);
            default:
                return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

public class McpOAuthTests
{
    private static readonly Uri Server = new("https://mcp.example.com/mcp");

    private static Dictionary<string, string> Query(Uri url) =>
        url.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));

    /// <summary>The user's browser: checks the sign-in request, then follows the redirect (first a forged one, then the real one).</summary>
    private static Func<Uri, Task> Browser(FakeAuthServer auth, string? error = null) => async url =>
    {
        var q = Query(url);
        Assert.Equal("https://auth.example.com/authorize", url.GetLeftPart(UriPartial.Path));
        Assert.Equal(("code", "client-123", "S256", "https://mcp.example.com/mcp", "read write"),
            (q["response_type"], q["client_id"], q["code_challenge_method"], q["resource"], q["scope"]));
        auth.Challenge = q["code_challenge"];
        using var http = new HttpClient();
        var redirect = q["redirect_uri"];
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync($"{redirect}?code=stolen&state=forged")).StatusCode);
        using var real = await http.GetAsync(error is null ? $"{redirect}?code=code-xyz&state={q["state"]}" : $"{redirect}?error={error}&state={q["state"]}");
        Assert.Equal(error is null ? HttpStatusCode.OK : HttpStatusCode.BadRequest, real.StatusCode);
    };

    [Fact]
    public async Task Discovery_registration_and_a_pkce_sign_in_yield_tokens_bound_to_the_server()
    {
        var auth = new FakeAuthServer();
        using var http = new HttpClient(auth);
        var oauth = await McpOAuth.DiscoverAsync(http, Server, clientId: null, scope: null, CancellationToken.None);
        Assert.True(auth.Registered);
        Assert.Equal(("https://auth.example.com/token", "client-123", "read write"), (oauth.TokenEndpoint, oauth.ClientId, oauth.Scope));

        var tokens = await McpOAuth.SignInAsync(http, oauth, Server, Browser(auth), CancellationToken.None);
        Assert.Equal(("access-1-abcdef", "refresh-1-abcdef"), (tokens.AccessToken, tokens.RefreshToken));
        Assert.True(tokens.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(50));
        var exchange = auth.TokenRequests.Single();
        Assert.Equal(("https://mcp.example.com/mcp", McpOAuth.RedirectUri(oauth.RedirectPort)), (exchange["resource"], exchange["redirect_uri"]));
    }

    [Fact]
    public async Task A_refused_sign_in_is_reported()
    {
        var auth = new FakeAuthServer();
        using var http = new HttpClient(auth);
        var oauth = await McpOAuth.DiscoverAsync(http, Server, null, null, CancellationToken.None);
        var ex = await Assert.ThrowsAsync<UnspokenException>(() => McpOAuth.SignInAsync(http, oauth, Server, Browser(auth, "access_denied"), CancellationToken.None));
        Assert.Contains("access_denied", ex.Message, StringComparison.Ordinal);
        Assert.Empty(auth.TokenRequests);
    }

    [Fact]
    public async Task Insecure_authorization_servers_are_refused()
    {
        using var http = new HttpClient(new FakeHttp(r => r.RequestUri!.AbsolutePath.Contains("protected-resource", StringComparison.Ordinal)
            ? (HttpStatusCode.OK, """{"authorization_servers":["http://auth.example.com"]}""")
            : (HttpStatusCode.NotFound, "")));
        var ex = await Assert.ThrowsAsync<UnspokenException>(() => McpOAuth.DiscoverAsync(http, Server, null, null, CancellationToken.None));
        Assert.Contains("isn't https", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_gateway_refreshes_an_expiring_token_before_starting_the_server_and_masks_it()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        var auth = new FakeAuthServer();
        broker.OAuthHttp = new HttpClient(auth);
        var oauth = await McpOAuth.DiscoverAsync(broker.OAuthHttp, Server, null, null, CancellationToken.None);
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetDownstream("search", new DownstreamServer { Url = Server.ToString() });
            SecretBroker.StoreOAuthTokens(v, "search", v.Downstreams["search"], oauth,
                new OAuthTokens("access-1-abcdef", "refresh-1-abcdef", DateTimeOffset.UtcNow.AddSeconds(30)));
        });

        var (_, _, _, headers, redactions) = broker.ResolveDownstream("search");
        Assert.Equal("Bearer access-2-abcdef", headers["Authorization"]);
        Assert.Contains(redactions, r => r.Value == "access-2-abcdef");
        Assert.Equal("refresh_token", auth.TokenRequests.Single()["grant_type"]);
        using (var vault = broker.OpenVault(writable: false))
        {
            Assert.Equal("refresh-2-abcdef", vault.GetValueForInjection(DownstreamOAuth.RefreshSecret("search")));
            Assert.True(vault.Downstreams["search"].OAuth!.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(50));
        }

        broker.ResolveDownstream("search"); // still fresh: no second refresh
        Assert.Single(auth.TokenRequests);
    }

    [Fact]
    public void Without_a_refresh_token_an_expired_sign_in_asks_for_login()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetDownstream("search", new DownstreamServer { Url = Server.ToString() });
            SecretBroker.StoreOAuthTokens(v, "search", v.Downstreams["search"],
                new DownstreamOAuth { AuthorizationEndpoint = "https://auth.example.com/a", TokenEndpoint = "https://auth.example.com/t", ClientId = "c" },
                new OAuthTokens("access-1-abcdef", null, DateTimeOffset.UtcNow.AddMinutes(-1)));
        });

        var ex = Assert.Throws<UnspokenException>(() => broker.ResolveDownstream("search"));
        Assert.Contains("unspoken gateway login search", ex.Message, StringComparison.Ordinal);
    }
}
