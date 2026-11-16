using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>A Streamable HTTP MCP server: JSON for initialize and calls, an SSE stream (with a server ping first) for tools/list.</summary>
internal sealed class FakeRemoteMcp : HttpMessageHandler
{
    public const string Session = "sess-42";

    public List<(HttpMethod Method, Dictionary<string, string> Headers, JsonObject? Body)> Requests { get; } = [];

    public Func<HttpRequestMessage, HttpResponseMessage?>? Override { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var text = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        var body = text is null ? null : JsonNode.Parse(text) as JsonObject;
        Requests.Add((request.Method, request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase), body));
        if (Override?.Invoke(request) is { } custom)
        {
            return custom;
        }

        var method = body?["method"]?.GetValue<string>();
        var id = body?["id"]?.DeepClone();
        var token = request.Headers.Authorization?.Parameter;
        HttpResponseMessage Json(JsonNode result) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result }.ToJsonString(), Encoding.UTF8, "application/json"),
        };

        switch (method)
        {
            case "initialize":
                var init = Json(new JsonObject { ["protocolVersion"] = "2025-06-18", ["capabilities"] = new JsonObject() });
                init.Headers.Add("Mcp-Session-Id", Session);
                return init;
            case "tools/list":
                var list = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = new JsonObject
                {
                    ["tools"] = new JsonArray(new JsonObject { ["name"] = "search", ["inputSchema"] = new JsonObject { ["type"] = "object" } }),
                } };
                var sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"ping\"}\n\n" + $"event: message\ndata: {list.ToJsonString()}\n\n";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sse, Encoding.UTF8, "text/event-stream") };
            case "tools/call":
                return Json(new JsonObject
                {
                    ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = $"found 3 results (authorized as {token})" }),
                });
            default:
                return new HttpResponseMessage(HttpStatusCode.Accepted); // notifications and our answers to the server
        }
    }
}

public class RemoteGatewayTests
{
    private const string Token = "ghp_remote_gateway_token_9876";

    [Fact]
    public async Task A_remote_server_is_fronted_over_streamable_http_with_the_token_only_in_its_header()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home, ("search-token", Token, [], false));
        BrokerFactory.WithVault(broker, v => v.SetDownstream("search", new DownstreamServer
        {
            Url = "https://mcp.example.com/mcp", Headers = { ["Authorization"] = "Bearer {{secret:search-token}}", ["X-Team"] = "blue" },
        }));
        ConfigStore.Save(home.Paths, new UnspokenConfig { ApprovalPopup = false });
        var remote = new FakeRemoteMcp();
        await using var gateway = new McpGateway(broker, (name, config, _, _, headers, redactions, _) =>
            Task.FromResult<IMcpConnection>(new HttpMcpConnection(name, new Uri(config.Url!), headers, redactions, remote)));

        var output = new StringWriter();
        await new McpServer(broker, "copilot", new StringReader(
            """
            {"jsonrpc":"2.0","id":1,"method":"tools/list"}
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search__search","arguments":{"q":"x"}}}
            """ + "\n"), output, gateway: gateway).RunAsync();
        var responses = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => JsonNode.Parse(l)!).ToList();

        Assert.Contains(responses.Single(r => r["id"]!.GetValue<int>() == 1)["result"]!["tools"]!.AsArray(),
            t => t!["name"]!.GetValue<string>() == "search__search");
        var call = responses.Single(r => r["id"]!.GetValue<int>() == 2).ToJsonString();
        Assert.Contains("found 3 results", call, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, call, StringComparison.Ordinal); // echoed token is masked

        Assert.All(remote.Requests, r => Assert.Equal($"Bearer {Token}", r.Headers["Authorization"]));
        Assert.All(remote.Requests, r => Assert.Equal("blue", r.Headers["X-Team"]));
        Assert.False(remote.Requests[0].Headers.ContainsKey("Mcp-Session-Id"));
        Assert.All(remote.Requests.Skip(1), r => Assert.Equal(FakeRemoteMcp.Session, r.Headers["Mcp-Session-Id"]));
        Assert.All(remote.Requests.Skip(1), r => Assert.Equal("2025-06-18", r.Headers["MCP-Protocol-Version"]));
        Assert.Contains(remote.Requests, r => r.Body?["id"]?.ToString() == "s1" && r.Body["result"] is JsonObject); // ping answered
    }

    [Fact]
    public async Task Redirects_refusals_and_expired_sessions_are_reported_without_leaking_the_token()
    {
        var remote = new FakeRemoteMcp();
        var headers = new Dictionary<string, string> { ["Authorization"] = $"Bearer {Token}" };
        var connection = new HttpMcpConnection("search", new Uri("https://mcp.example.com/mcp"), headers, [new("search-token", Token)], remote);
        await connection.RequestAsync("initialize", new JsonObject(), CancellationToken.None);

        remote.Override = _ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://evil.example/") } };
        var redirect = await Assert.ThrowsAsync<UnspokenException>(() => connection.RequestAsync("tools/list", null, CancellationToken.None));
        Assert.Contains("redirects aren't followed", redirect.Message, StringComparison.Ordinal);

        remote.Override = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized);
        Assert.Contains("refused the credentials", (await Assert.ThrowsAsync<UnspokenException>(
            () => connection.RequestAsync("tools/list", null, CancellationToken.None))).Message, StringComparison.Ordinal);

        remote.Override = _ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"bad token TOKEN"}}""".Replace("TOKEN", Token, StringComparison.Ordinal),
                Encoding.UTF8, "application/json"),
        };
        var error = await Assert.ThrowsAsync<McpRemoteException>(() => connection.RequestAsync("tools/list", null, CancellationToken.None));
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);

        remote.Override = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        await Assert.ThrowsAsync<UnspokenException>(() => connection.RequestAsync("tools/list", null, CancellationToken.None));
        Assert.False(connection.IsAlive); // the gateway starts a new session on the next call

        remote.Override = null;
        await connection.DisposeAsync();
        Assert.DoesNotContain(remote.Requests, r => r.Method == HttpMethod.Delete); // expired: nothing to end
    }

    [Fact]
    public async Task Ending_the_gateway_ends_the_remote_session()
    {
        var remote = new FakeRemoteMcp();
        var connection = new HttpMcpConnection("search", new Uri("https://mcp.example.com/mcp"), new Dictionary<string, string>(), [], remote);
        await connection.RequestAsync("initialize", new JsonObject(), CancellationToken.None);
        await connection.DisposeAsync();
        var delete = Assert.Single(remote.Requests, r => r.Method == HttpMethod.Delete);
        Assert.Equal(FakeRemoteMcp.Session, delete.Headers["Mcp-Session-Id"]);
    }

    [Theory]
    [InlineData("http://mcp.example.com/mcp", null)] // plain http off this machine
    [InlineData("https://user:pw@mcp.example.com/mcp", null)]
    [InlineData("https://mcp.example.com/mcp?key={{secret:search-token}}", null)]
    [InlineData("https://mcp.example.com/mcp", "Host")]
    [InlineData("https://mcp.example.com/mcp", "Mcp-Session-Id")]
    [InlineData("https://mcp.example.com/mcp", "Bad Header")]
    public void Unsafe_remote_servers_are_refused(string url, string? header)
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        var server = new DownstreamServer { Url = url };
        if (header is not null)
        {
            server.Headers[header] = "x";
        }

        Assert.Throws<UnspokenException>(() => BrokerFactory.WithVault(broker, v => v.SetDownstream("search", server)));
        BrokerFactory.WithVault(broker, v => v.SetDownstream("local", new DownstreamServer { Url = "http://localhost:3000/mcp" }));
        Assert.Throws<UnspokenException>(() => BrokerFactory.WithVault(broker, v => v.SetDownstream("both", new DownstreamServer
        {
            Url = "https://mcp.example.com/mcp", Command = "npx",
        })));
    }
}
