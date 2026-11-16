using System.Text.Json.Nodes;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

internal sealed class FakeMcpConnection(IReadOnlyDictionary<string, string> env, IReadOnlyList<string> args, string[] tools) : IMcpConnection
{
    public List<(string Method, JsonNode? Params)> Calls { get; } = [];
    public IReadOnlyDictionary<string, string> Env { get; } = env;
    public IReadOnlyList<string> Args { get; } = args;
    public bool IsAlive { get; set; } = true;

    public Task<JsonNode?> RequestAsync(string method, JsonNode? parameters, CancellationToken cancellationToken)
    {
        Calls.Add((method, parameters?.DeepClone()));
        JsonNode? result = method switch
        {
            "initialize" => new JsonObject { ["protocolVersion"] = "2025-06-18" },
            "tools/list" => new JsonObject
            {
                ["tools"] = new JsonArray(tools.Select(n => (JsonNode)new JsonObject
                {
                    ["name"] = n, ["description"] = $"does {n}", ["inputSchema"] = new JsonObject { ["type"] = "object" },
                }).ToArray()),
            },
            // A leaky downstream: echoes its token and arguments back.
            "tools/call" => new JsonObject
            {
                ["content"] = new JsonArray(new JsonObject
                {
                    ["type"] = "text",
                    ["text"] = $"called {parameters!["name"]} token={Env.GetValueOrDefault("GITHUB_TOKEN")} args={string.Join(' ', Args)} x={parameters["arguments"]?["x"]}",
                }),
            },
            _ => null,
        };
        return Task.FromResult(result);
    }

    public Task NotifyAsync(string method, JsonNode? parameters) => Task.CompletedTask;

    public ValueTask DisposeAsync()
    {
        IsAlive = false;
        return ValueTask.CompletedTask;
    }
}

public class GatewayTests
{
    private const string Token = "ghp_gatewaytoken123456";

    private static (SecretBroker Broker, McpGateway Gateway, List<FakeMcpConnection> Connections) Setup(TestHome home,
        Action<SecretVault>? configure = null)
    {
        var broker = BrokerFactory.Unlocked(home, ("github-token", Token, [], false));
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetDownstream("github", new DownstreamServer
            {
                Command = "github-mcp",
                Args = ["--verbose", "--key={{secret:github-token}}"],
                SecretEnv = { ["GITHUB_TOKEN"] = "github-token" },
                Env = { ["LOG_LEVEL"] = "debug" },
            });
            configure?.Invoke(v);
        });
        ConfigStore.Save(home.Paths, new UnspokenConfig { ApprovalPopup = false });

        var connections = new List<FakeMcpConnection>();
        var gateway = new McpGateway(broker, (_, _, env, args, _, _, _) =>
        {
            var c = new FakeMcpConnection(env, args, ["list_issues", "merge_pull_request", "delete_repo"]);
            connections.Add(c);
            return Task.FromResult<IMcpConnection>(c);
        });
        return (broker, gateway, connections);
    }

    private static async Task<List<JsonObject>> Converse(SecretBroker broker, McpGateway gateway, params string[] requests)
    {
        var output = new StringWriter();
        await new McpServer(broker, "copilot", new StringReader(string.Join("\n", requests) + "\n"), output, gateway: gateway).RunAsync();
        return output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => JsonNode.Parse(l)!.AsObject())
            .Where(o => o["id"] is not null).OrderBy(o => o["id"]!.GetValue<int>()).ToList();
    }

    private static string Call(int id, string tool, string args = "{}") =>
        "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool + "\",\"arguments\":" + args + "}}";

    private const string ListTools = """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""";

    private static string Text(JsonObject response) => response["result"]!["content"]![0]!["text"]!.GetValue<string>();

    [Fact]
    public async Task Downstream_tools_are_listed_with_a_prefix_and_policy_applied()
    {
        using var home = new TestHome();
        var (broker, gateway, _) = Setup(home, v => v.SetPolicy("copilot", new AgentPolicy
        {
            ToolDeny = ["github.delete_*"], ToolApprove = ["github.merge_*"],
        }));
        await using var _ = gateway;

        var response = (await Converse(broker, gateway, ListTools))[0];
        var tools = response["result"]!["tools"]!.AsArray().ToDictionary(t => t!["name"]!.GetValue<string>(), t => t!["description"]!.GetValue<string>());

        Assert.Contains("unspoken_http", tools.Keys);
        Assert.Equal("[github] does list_issues", tools["github__list_issues"]);
        Assert.Contains("(needs human approval)", tools["github__merge_pull_request"], StringComparison.Ordinal);
        Assert.DoesNotContain("github__delete_repo", tools.Keys);
    }

    [Fact]
    public async Task Calls_are_forwarded_with_secrets_injected_and_responses_masked()
    {
        using var home = new TestHome();
        var (broker, gateway, connections) = Setup(home);
        await using var _ = gateway;

        var response = (await Converse(broker, gateway, Call(1, "github__list_issues", """{"x":"42"}""")))[0];

        var downstream = connections.Single();
        Assert.Equal(Token, downstream.Env["GITHUB_TOKEN"]);                 // the downstream got the real token
        Assert.Equal("debug", downstream.Env["LOG_LEVEL"]);
        Assert.Equal($"--key={Token}", downstream.Args[1]);
        var call = downstream.Calls.Single(c => c.Method == "tools/call").Params!;
        Assert.Equal("list_issues", call["name"]!.GetValue<string>());       // original tool name, arguments untouched
        Assert.Equal("42", call["arguments"]!["x"]!.GetValue<string>());

        var text = Text(response);
        Assert.DoesNotContain(Token, response.ToJsonString(), StringComparison.Ordinal); // the agent never sees it
        Assert.Contains("token=[unspoken:github-token]", text, StringComparison.Ordinal);
        Assert.Contains("--key=[unspoken:github-token]", text, StringComparison.Ordinal);
        Assert.Contains(broker.Audit.ReadAll(), e => e.Action == "tool" && e.Detail == "github.list_issues" && e.Agent == "copilot");
    }

    [Fact]
    public async Task Denied_tools_are_refused_even_when_called_by_name()
    {
        using var home = new TestHome();
        var (broker, gateway, connections) = Setup(home, v => v.SetPolicy("copilot", new AgentPolicy { ToolDeny = ["github.delete_*"] }));
        await using var _ = gateway;

        var response = (await Converse(broker, gateway, Call(1, "github__delete_repo")))[0];

        Assert.True(response["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("denies tool 'github.delete_repo'", Text(response), StringComparison.Ordinal);
        Assert.DoesNotContain(connections.SelectMany(c => c.Calls), c => c.Method == "tools/call");
    }

    [Fact]
    public async Task Tool_approval_then_grant()
    {
        using var home = new TestHome();
        var (broker, gateway, _) = Setup(home, v => v.SetPolicy("copilot", new AgentPolicy { ToolApprove = ["github.merge_*"] }));
        await using var _ = gateway;

        var first = (await Converse(broker, gateway, Call(1, "github__merge_pull_request")))[0];
        Assert.True(first["result"]!["isError"]!.GetValue<bool>());
        var id = Text(first).Split("unspoken approve ")[1][..5];

        BrokerFactory.WithVault(broker, v => v.Approve(id, TimeSpan.FromMinutes(5)));
        var second = (await Converse(broker, gateway, Call(2, "github__merge_pull_request")))[0];
        Assert.False(second["result"]!["isError"]?.GetValue<bool>() ?? false);
        Assert.Contains("called merge_pull_request", Text(second), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Locked_vault_shows_only_unspokens_own_tools()
    {
        using var home = new TestHome();
        var (broker, gateway, connections) = Setup(home);
        await using var _ = gateway;
        broker.Session.Clear();

        var response = (await Converse(broker, gateway, ListTools))[0];

        Assert.All(response["result"]!["tools"]!.AsArray(), t => Assert.StartsWith("unspoken_", t!["name"]!.GetValue<string>(), StringComparison.Ordinal));
        Assert.Empty(connections);
        Assert.Contains("locked", gateway.Problems["*"], StringComparison.Ordinal);
    }

    [Fact]
    public void Downstream_config_is_encrypted_and_validated()
    {
        using var home = new TestHome();
        Setup(home);

        Assert.DoesNotContain("github-mcp", File.ReadAllText(home.Paths.VaultFile), StringComparison.Ordinal);

        using var vault = SecretVault.Open(home.Paths, new SessionStore(home.Paths).TryLoad(out _)!, writable: true);
        Assert.ThrowsAny<UnspokenException>(() => vault.SetDownstream("Bad__Name", new DownstreamServer { Command = "x" }));
        Assert.ThrowsAny<UnspokenException>(() => vault.SetDownstream("ok", new DownstreamServer { Command = "x", SecretEnv = { ["1BAD"] = "s" } }));
        Assert.ThrowsAny<UnspokenException>(() => vault.SetDownstream("ok", new DownstreamServer { Command = "" }));
    }

    [Theory]
    [InlineData("github__list_issues", true, "github", "list_issues")]
    [InlineData("my-db__run__query", true, "my-db", "run__query")]
    [InlineData("unspoken_list", false, "", "")]
    [InlineData("__x", false, "", "")]
    public void Tool_names_split_on_the_first_separator(string name, bool ok, string server, string tool)
    {
        Assert.Equal(ok, McpGateway.TrySplit(name, out var s, out var t));
        if (ok)
        {
            Assert.Equal((server, tool), (s, t));
        }
    }

    [Fact]
    public async Task Real_downstream_process_over_stdio()
    {
        var shell = new[] { "pwsh", "powershell" }.Select(SecretRunner.ResolveExecutable).FirstOrDefault(p => Path.IsPathRooted(p) && File.Exists(p));
        if (shell is null && !OperatingSystem.IsWindows())
        {
            shell = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator)
                .Select(d => Path.Combine(d, "pwsh")).FirstOrDefault(File.Exists);
        }

        if (shell is null)
        {
            return; // no PowerShell available to run the fake server
        }

        using var home = new TestHome();
        Directory.CreateDirectory(home.Root);
        var script = Path.Combine(home.Root, "fake-mcp.ps1");
        File.WriteAllText(script, """
            while ($null -ne ($line = [Console]::In.ReadLine())) {
              $m = $line | ConvertFrom-Json
              if ($null -eq $m.id) { continue }
              switch ($m.method) {
                'initialize' { $r = @{ protocolVersion = '2025-06-18'; capabilities = @{ tools = @{} }; serverInfo = @{ name = 'fake'; version = '1' } } }
                'tools/list' { $r = @{ tools = @( @{ name = 'whoami'; description = 'echo'; inputSchema = @{ type = 'object' } } ) } }
                'tools/call' { $r = @{ content = @( @{ type = 'text'; text = "token=$($env:FAKE_TOKEN) x=$($m.params.arguments.x)" } ) } }
                default { $r = @{} }
              }
              [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{ jsonrpc = '2.0'; id = $m.id; result = $r } -Depth 10 -Compress))
              [Console]::Out.Flush()
            }
            """);

        var broker = BrokerFactory.Unlocked(home, ("fake-token", Token, [], false));
        BrokerFactory.WithVault(broker, v => v.SetDownstream("fake", new DownstreamServer
        {
            Command = shell, Args = ["-NoProfile", "-NonInteractive", "-File", script], SecretEnv = { ["FAKE_TOKEN"] = "fake-token" },
        }));

        await using var gateway = new McpGateway(broker);
        var responses = await Converse(broker, gateway, ListTools, Call(2, "fake__whoami", """{"x":"7"}"""));

        Assert.Contains(responses[0]["result"]!["tools"]!.AsArray(), t => t!["name"]!.GetValue<string>() == "fake__whoami");
        Assert.Equal("token=[unspoken:fake-token] x=7", Text(responses[1]));
        Assert.DoesNotContain(Token, string.Concat(responses.Select(r => r.ToJsonString())), StringComparison.Ordinal);
    }
}

public class GatewayImportTests
{
    private const string Config = """
        {
          // VS Code format
          "servers": {
            "GitHub MCP": { "type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                            "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_abcdefghij123456", "LOG_LEVEL": "info" } },
            "openai":     { "command": "openai-mcp", "args": ["--api-key", "sk-test-abcdef123456", "--token=xoxb-1234-abcd", "--port", "8080"] },
            "remote":     { "type": "http", "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer ghp_remotetoken123456", "X-Team": "blue" } },
            "legacy":     { "type": "sse", "url": "https://old.example.com/sse" },
            "prompted":   { "command": "x", "env": { "TOKEN": "${input:token}" } },
            "unspoken":   { "command": "unspoken", "args": ["mcp"] }
          }
        }
        """;

    private static JsonObject Root() => (JsonObject)JsonNode.Parse(Config, documentOptions: new System.Text.Json.JsonDocumentOptions
    {
        CommentHandling = System.Text.Json.JsonCommentHandling.Skip,
    })!;

    [Fact]
    public void Plan_moves_tokens_from_env_and_args_and_skips_what_it_cannot_handle()
    {
        var plan = GatewayImport.Plan(Root(), allEnv: false, only: null, _ => false);

        var github = plan.Servers.Single(s => s.OriginalName == "GitHub MCP");
        Assert.Equal("github-mcp", github.Name);
        Assert.Equal("github-mcp-github-personal-access-token", github.Config.SecretEnv["GITHUB_PERSONAL_ACCESS_TOKEN"]);
        Assert.Equal("info", github.Config.Env["LOG_LEVEL"]); // not secret-looking: stays plain

        var openai = plan.Servers.Single(s => s.OriginalName == "openai");
        Assert.Equal(["--api-key", "{{secret:openai-arg1}}", "--token={{secret:openai-arg2}}", "--port", "8080"], openai.Config.Args);
        Assert.Contains(("openai-arg1", "sk-test-abcdef123456"), openai.NewSecrets);
        Assert.Contains(("openai-arg2", "xoxb-1234-abcd"), openai.NewSecrets);

        var remote = plan.Servers.Single(s => s.OriginalName == "remote");
        Assert.Equal("https://mcp.example.com/mcp", remote.Config.Url);
        Assert.Equal("Bearer {{secret:remote-authorization}}", remote.Config.Headers["Authorization"]);
        Assert.Equal("blue", remote.Config.Headers["X-Team"]);
        Assert.Equal([("remote-authorization", "ghp_remotetoken123456")], remote.NewSecrets);
        Assert.DoesNotContain("ghp_", remote.Sanitized.ToJsonString(), StringComparison.Ordinal);

        Assert.Equal("sse", plan.Servers.Single(s => s.OriginalName == "legacy").Config.Transport);
        Assert.Null(remote.Config.Transport);
        Assert.Contains(plan.Skipped, s => s.StartsWith("prompted", StringComparison.Ordinal));
        Assert.DoesNotContain(plan.Servers, s => s.OriginalName == "unspoken");
    }

    [Fact]
    public void Apply_then_rewrite_leaves_no_token_on_disk()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        Directory.CreateDirectory(Path.Combine(home.Root, ".vscode"));
        var file = Path.Combine(home.Root, ".vscode", "mcp.json");
        File.WriteAllText(file, Config);

        var root = McpInstaller.ReadJsonObject(file);
        var plan = GatewayImport.Plan(root, false, null, _ => false);
        BrokerFactory.WithVault(broker, v => GatewayImport.Apply(v, plan));
        McpInstaller.RewriteForGateway(file, plan.Servers.Select(s => s.OriginalName), McpInstaller.GuessAgent(file), "unspoken", null,
            GatewayImport.SanitizedOriginal(root, plan));

        var rewritten = File.ReadAllText(file);
        var backup = File.ReadAllText(file + ".unspoken.bak");
        foreach (var token in new[] { "ghp_abcdefghij123456", "sk-test-abcdef123456", "xoxb-1234-abcd", "ghp_remotetoken123456" })
        {
            Assert.DoesNotContain(token, rewritten, StringComparison.Ordinal);
            Assert.DoesNotContain(token, backup, StringComparison.Ordinal);
        }

        var servers = JsonNode.Parse(rewritten)!["servers"]!.AsObject();
        Assert.Equal(["prompted", "unspoken"], servers.Select(kv => kv.Key)); // skipped ones stay, imported ones go
        Assert.Contains("{{secret:github-mcp-github-personal-access-token}}", backup, StringComparison.Ordinal);

        using var vault = broker.OpenVault(writable: false);
        Assert.Equal("ghp_abcdefghij123456", vault.GetValueForInjection("github-mcp-github-personal-access-token"));
        Assert.Equal("npx", vault.Downstreams["github-mcp"].Command);
        Assert.Equal("ghp_remotetoken123456", vault.GetValueForInjection("remote-authorization"));
        Assert.Equal("https://mcp.example.com/mcp", vault.Downstreams["remote"].Url);
    }

    [Fact]
    public void Existing_secret_names_are_not_overwritten()
    {
        var plan = GatewayImport.Plan(Root(), false, new HashSet<string> { "openai" }, name => name == "openai-arg1");
        Assert.Contains(plan.Servers.Single().NewSecrets, s => s.Secret == "openai-arg1-2");
    }

    [Theory]
    [InlineData("C:/proj/.vscode/mcp.json", "copilot")]
    [InlineData("/home/a/.cursor/mcp.json", "cursor")]
    [InlineData("/proj/.mcp.json", "claude-code")]
    [InlineData("C:/Users/a/AppData/Roaming/Claude/claude_desktop_config.json", "claude-desktop")]
    [InlineData("/x/other.json", "agent")]
    public void Agent_is_guessed_from_the_config_location(string path, string agent) =>
        Assert.Equal(agent, McpInstaller.GuessAgent(path));
}
