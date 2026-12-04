using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

internal sealed class LambdaHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<(HttpRequestMessage Request, string? Body)> Seen { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        Seen.Add((request, body));
        return respond(request);
    }
}

public class HostPatternTests
{
    [Theory]
    [InlineData("api.stripe.com", "https://api.stripe.com/v1/charges", true)]
    [InlineData("api.stripe.com", "https://API.Stripe.com/x", true)]
    [InlineData("api.stripe.com", "https://evil.com/api.stripe.com", false)]
    [InlineData("api.stripe.com", "https://api.stripe.com.evil.com/", false)]
    [InlineData("api.stripe.com", "https://api.stripe.com:8443/", false)]
    [InlineData("api.stripe.com:8443", "https://api.stripe.com:8443/", true)]
    [InlineData("*.example.com", "https://a.b.example.com/", true)]
    [InlineData("*.example.com", "https://example.com/", false)]
    [InlineData("*.example.com", "https://notexample.com/", false)]
    [InlineData("localhost:5001", "http://localhost:5001/x", true)]
    public void Matches(string pattern, string url, bool expected) =>
        Assert.Equal(expected, HostPattern.Matches(HostPattern.Normalize(pattern), new Uri(url)));

    [Theory]
    [InlineData("https://API.example.com/", "api.example.com")]
    [InlineData("*.Example.com", "*.example.com")]
    public void Normalizes(string input, string expected) => Assert.Equal(expected, HostPattern.Normalize(input));

    [Theory]
    [InlineData("*")]
    [InlineData("exa mple.com")]
    [InlineData("http://x.com/path")]
    [InlineData("a.*.com")]
    public void Rejects_bad_patterns(string input) => Assert.Throws<UnspokenException>(() => HostPattern.Normalize(input));
}

public class HttpBrokerTests
{
    private const string Value = "sk_live_9a8b7c6d5e";

    [Theory]
    [InlineData("http://api.example.com/x")]
    [InlineData("ftp://api.example.com/x")]
    public void Only_https_or_loopback_http(string url) =>
        Assert.Equal(ExitCode.Denied, Assert.ThrowsAny<UnspokenException>(() => HttpBroker.ParseDestination(url)).Code);

    [Theory]
    [InlineData("https://{{secret:x}}.evil.com/")]
    [InlineData("https://api.example.com:{{secret:x}}/")]
    [InlineData("https://user:{{secret:x}}@api.example.com/")]
    public void Secrets_can_never_be_part_of_the_destination(string url) =>
        Assert.ThrowsAny<UnspokenException>(() => HttpBroker.ParseDestination(url));

    [Fact]
    public void Finds_placeholders_everywhere()
    {
        var request = new BrokeredRequest
        {
            Method = "POST",
            Url = "https://api.example.com/v1/x?key={{secret:a}}",
            Headers = new Dictionary<string, string> { ["X-Token"] = "{{secret:b}}" },
            Json = JsonNode.Parse("""{"nested":{"pw":"{{secret:c}}"},"list":["{{secret:a}}"]}"""),
            Auth = new HttpAuth("bearer", "d"),
        };

        Assert.Equal(["a", "b", "c", "d"], HttpBroker.ReferencedSecrets(request).Order());
    }

    [Fact]
    public async Task Fills_values_with_the_right_encoding_per_location()
    {
        var tricky = "p@ss \"quote\" \\ &x=1";
        var request = new BrokeredRequest
        {
            Method = "post",
            Url = "https://api.example.com/v1?key={{secret:s}}",
            Headers = new Dictionary<string, string> { ["X-Token"] = "t-{{secret:s}}" },
            Json = JsonNode.Parse("""{"password":"{{secret:s}}"}"""),
        };

        using var message = HttpBroker.Build(request, new Dictionary<string, string> { ["s"] = tricky });

        Assert.Equal(HttpMethod.Post, message.Method);
        Assert.Contains("key=" + Uri.EscapeDataString(tricky), message.RequestUri!.AbsoluteUri, StringComparison.Ordinal);
        Assert.Equal("t-" + tricky, message.Headers.GetValues("X-Token").Single());
        var body = JsonNode.Parse(await message.Content!.ReadAsStringAsync())!;
        Assert.Equal(tricky, body["password"]!.GetValue<string>()); // proper JSON escaping, no injection
        Assert.Equal("application/json", message.Content.Headers.ContentType!.MediaType);
    }

    [Fact]
    public void Basic_and_header_auth()
    {
        var basic = HttpBroker.Build(new BrokeredRequest { Method = "GET", Url = "https://x.com/", Auth = new HttpAuth("basic", "s", Username: "u") },
            new Dictionary<string, string> { ["s"] = "pw12" });
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("u:pw12")), basic.Headers.Authorization!.ToString());

        var header = HttpBroker.Build(new BrokeredRequest { Method = "GET", Url = "https://x.com/", Auth = new HttpAuth("header", "s", Header: "X-Api-Key") },
            new Dictionary<string, string> { ["s"] = "pw12" });
        Assert.Equal("pw12", header.Headers.GetValues("X-Api-Key").Single());
    }

    [Fact]
    public void Header_injection_is_refused()
    {
        var request = new BrokeredRequest { Method = "GET", Url = "https://x.com/", Headers = new Dictionary<string, string> { ["X"] = "{{secret:s}}" } };
        Assert.ThrowsAny<UnspokenException>(() => HttpBroker.Build(request, new Dictionary<string, string> { ["s"] = "a\r\nInjected: 1" }));
    }

    [Fact]
    public async Task Responses_are_redacted_cookies_hidden_and_redirects_not_followed()
    {
        var handler = new LambdaHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.Found)
            {
                Content = new StringContent($"{{\"echo\":\"{Value}\"}}", Encoding.UTF8, "application/json"),
            };
            r.Headers.Location = new Uri("https://elsewhere.example/next");
            r.Headers.Add("Set-Cookie", "session=abc123; HttpOnly");
            r.Headers.Add("X-Echo", Value);
            return r;
        });
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/");

        var response = await HttpSender.SendAsync(handler, request, [new("stripe", Value)], TimeSpan.FromSeconds(5));

        Assert.Equal(302, response.Status);
        Assert.Single(handler.Seen); // the redirect was not followed
        Assert.DoesNotContain(Value, response.Body, StringComparison.Ordinal);
        Assert.Contains("[unspoken:stripe]", response.Body, StringComparison.Ordinal);
        Assert.Equal("[cookie hidden]", response.Headers.Single(h => h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)).Value);
        Assert.Equal("[unspoken:stripe]", response.Headers.Single(h => h.Key == "X-Echo").Value);
    }

    [Fact]
    public async Task Binary_bodies_are_not_shown_and_text_is_truncated()
    {
        var binary = new LambdaHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[10]) { Headers = { ContentType = new("image/png") } },
        });
        using var r1 = new HttpRequestMessage(HttpMethod.Get, "https://x.com/");
        Assert.StartsWith("[10 bytes of image/png", (await HttpSender.SendAsync(binary, r1, [], TimeSpan.FromSeconds(5))).Body, StringComparison.Ordinal);

        var big = new LambdaHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new string('a', HttpBroker.MaxBodyChars + 10)) });
        using var r2 = new HttpRequestMessage(HttpMethod.Get, "https://x.com/");
        var response = await HttpSender.SendAsync(big, r2, [], TimeSpan.FromSeconds(5));
        Assert.True(response.Truncated);
        Assert.Equal(HttpBroker.MaxBodyChars, response.Body.Length);
    }
}

public class HttpBrokerPolicyTests
{
    private const string Value = "ghp_token_1234567890";

    private static SecretBroker Setup(TestHome home, bool sensitive = false, params string[] hosts)
    {
        var broker = BrokerFactory.Unlocked(home, ("github", Value, ["dev"], sensitive));
        BrokerFactory.WithVault(broker, v =>
        {
            foreach (var host in hosts)
            {
                v.AllowHost("github", host);
            }
        });
        return broker;
    }

    private static BrokeredRequest GitHub(string url = "https://api.github.com/user") =>
        new() { Method = "GET", Url = url, Auth = new HttpAuth("bearer", "github") };

    [Fact]
    public void Unbound_secrets_cant_be_sent_anywhere_and_the_error_says_what_to_ask()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareHttp("copilot", GitHub()));

        Assert.Equal(ExitCode.Denied, ex.Code);
        Assert.Contains("unspoken allow-host github api.github.com", ex.Message, StringComparison.Ordinal);
        Assert.Contains(broker.Audit.ReadAll(), e => e.Action == "http" && !e.Ok);
    }

    [Fact]
    public void Bound_secret_only_goes_to_its_host()
    {
        using var home = new TestHome();
        var broker = Setup(home, false, "api.github.com");

        var (message, _) = broker.PrepareHttp("copilot", GitHub());
        Assert.Equal("Bearer " + Value, message.Headers.Authorization!.ToString());

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareHttp("copilot", GitHub("https://evil.example/collect")));
        Assert.Equal(ExitCode.Denied, ex.Code);
    }

    [Fact]
    public void Sensitive_secrets_need_approval_before_anything_is_built()
    {
        using var home = new TestHome();
        var broker = Setup(home, true, "api.github.com");

        Assert.Throws<ApprovalRequiredException>(() => broker.PrepareHttp("copilot", GitHub()));
    }

    [Fact]
    public void Audit_records_method_host_and_path_template_but_no_values()
    {
        using var home = new TestHome();
        var broker = Setup(home, false, "api.github.com");
        BrokerFactory.WithVault(broker, v => v.SetAllowInBody("github", true)); // this test puts it in the query/body

        broker.PrepareHttp("copilot", GitHub("https://api.github.com/repos/x/y?token={{secret:github}}"));

        var entry = broker.Audit.ReadAll().Last(e => e.Action == "http");
        Assert.Equal("GET api.github.com/repos/x/y", entry.Detail);
        Assert.DoesNotContain(Value, File.ReadAllText(home.Paths.AuditFile), StringComparison.Ordinal);
    }

    [Fact]
    public void Host_bindings_survive_replacing_the_value()
    {
        using var home = new TestHome();
        var broker = Setup(home, false, "api.github.com");
        BrokerFactory.WithVault(broker, v => v.Set("github", "new-token-value-123"));

        using var vault = broker.OpenVault(writable: false);
        Assert.Equal(["api.github.com"], vault.AllowedHostsOf("github"));
    }

    [Fact]
    public async Task Mcp_http_tool_end_to_end_never_returns_the_value()
    {
        using var home = new TestHome();
        var broker = Setup(home, false, "api.github.com");
        var handler = new LambdaHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($"{{\"login\":\"ada\",\"leaked\":\"{Value}\"}}", Encoding.UTF8, "application/json"),
        });
        broker.HttpHandler = handler;

        var input = new StringReader(
            """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unspoken_http","arguments":{"url":"https://api.github.com/user","auth":{"type":"bearer","secret":"github"}}}}""" + "\n");
        var output = new StringWriter();
        await new McpServer(broker, "copilot", input, output).RunAsync();

        Assert.Equal("Bearer " + Value, handler.Seen.Single().Request.Headers.Authorization!.ToString());
        var raw = output.ToString();
        Assert.DoesNotContain(Value, raw, StringComparison.Ordinal);
        var result = JsonNode.Parse(raw)!["result"]!;
        Assert.Equal(200, result["structuredContent"]!["status"]!.GetValue<int>());
        Assert.Contains("[unspoken:github]", result["structuredContent"]!["body"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("bearer:gh", "bearer", "gh", null, null)]
    [InlineData("basic:ada:pw", "basic", "pw", "ada", null)]
    [InlineData("header:X-Api-Key:k", "header", "k", null, "X-Api-Key")]
    public void Cli_auth_specs_parse(string spec, string type, string secret, string? user, string? header) =>
        Assert.Equal(new HttpAuth(type, secret, user, header), HttpExecution.ParseAuth(spec));

    [Fact]
    public async Task Real_network_stack_against_a_loopback_echo_server()
    {
        using var home = new TestHome();
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var broker = Setup(home, false, $"localhost:{port}");
        BrokerFactory.WithVault(broker, v => v.SetAllowInBody("github", true)); // this test puts it in the query/body

        // Minimal HTTP/1.1 server: echoes the raw request (headers + body) back as the response body.
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            var buffer = new byte[16384];
            var received = new StringBuilder();
            while (!received.ToString().Contains("\r\n\r\n", StringComparison.Ordinal) || received.ToString().Split("\r\n\r\n")[1].Length < 2)
            {
                var n = await stream.ReadAsync(buffer);
                if (n == 0)
                {
                    break;
                }

                received.Append(Encoding.UTF8.GetString(buffer, 0, n));
            }

            var echo = Encoding.UTF8.GetBytes(received.ToString());
            var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {echo.Length}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(head);
            await stream.WriteAsync(echo);
            return received.ToString();
        });

        var (response, _) = await HttpExecution.SendAsync(broker, "copilot", new BrokeredRequest
        {
            Method = "POST",
            Url = $"http://localhost:{port}/echo",
            Auth = new HttpAuth("bearer", "github"),
            Json = JsonNode.Parse("""{"pw":"{{secret:github}}"}"""),
        }, TimeSpan.FromSeconds(10));
        var serverSaw = await server;
        listener.Stop();

        Assert.Contains("Bearer " + Value, serverSaw, StringComparison.Ordinal);        // the API got the real key
        Assert.Contains($"\"pw\":\"{Value}\"", serverSaw, StringComparison.Ordinal);
        Assert.Equal(200, response.Status);
        Assert.DoesNotContain(Value, response.Body, StringComparison.Ordinal);          // the agent never sees it
        Assert.Contains("Bearer [unspoken:github]", response.Body, StringComparison.Ordinal);
    }
}
