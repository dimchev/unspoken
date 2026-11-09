using System.Text.Json.Nodes;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

public class McpServerTests
{
    private const string Value = "mcp-secret-value-4242";

    private static async Task<List<JsonObject>> Converse(SecretBroker broker, string? agent, params string[] requests)
    {
        var input = new StringReader(string.Join("\n", requests) + "\n");
        var output = new StringWriter();
        await new McpServer(broker, agent, input, output).RunAsync();
        return output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => JsonNode.Parse(l)!.AsObject())
            .OrderBy(o => o["id"]!.GetValue<int>())
            .ToList();
    }

    private static string Call(int id, string tool, string arguments) =>
        "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool + "\",\"arguments\":" + arguments + "}}";

    private static string Text(JsonObject response) => response["result"]!["content"]![0]!["text"]!.GetValue<string>();

    [Fact]
    public async Task Handshake_and_tool_listing()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);

        var responses = await Converse(broker, null,
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"Visual Studio Code","version":"1"}}}""",
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":3,"method":"ping"}""",
            """{"jsonrpc":"2.0","id":4,"method":"nope"}""");

        Assert.Equal(4, responses.Count); // the notification gets no response
        Assert.Equal("2025-06-18", responses[0]["result"]!["protocolVersion"]!.GetValue<string>());
        Assert.Equal("unspoken", responses[0]["result"]!["serverInfo"]!["name"]!.GetValue<string>());
        var tools = responses[1]["result"]!["tools"]!.AsArray().Select(t => t!["name"]!.GetValue<string>());
        Assert.Equal(["unspoken_status", "unspoken_list", "unspoken_run", "unspoken_http", "unspoken_generate"], tools);
        Assert.Equal(-32601, responses[3]["error"]!["code"]!.GetValue<int>());
    }

    [Fact]
    public async Task Run_tool_injects_and_redacts()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home, ("api-token", Value, [], false));
        var (cmd, args) = OperatingSystem.IsWindows()
            ? ("cmd", """["/c","echo token=%TOKEN%"]""")
            : ("sh", """["-c","echo token=$TOKEN"]""");

        var responses = await Converse(broker, "copilot",
            Call(1, "unspoken_run", "{\"command\":\"" + cmd + "\",\"args\":" + args + ",\"env\":{\"TOKEN\":\"api-token\"}}"));

        var raw = responses[0].ToJsonString();
        Assert.DoesNotContain(Value, raw, StringComparison.Ordinal);
        Assert.Contains("token=[unspoken:api-token]", Text(responses[0]), StringComparison.Ordinal);
        Assert.Equal(0, responses[0]["result"]!["structuredContent"]!["exitCode"]!.GetValue<int>());
        Assert.Contains(broker.Audit.ReadAll(), e => e.Action == "run" && e.Agent == "copilot");
    }

    [Fact]
    public async Task List_shows_only_what_the_agent_may_use_and_never_values()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home, ("visible", Value, ["dev"], false), ("hidden", "hidden-value-1", ["prod"], false),
            ("guarded", "guarded-value-1", ["dev"], true));
        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy { Deny = ["tag:prod"] }));

        var responses = await Converse(broker, "copilot", Call(1, "unspoken_list", "{}"));

        var raw = responses[0].ToJsonString();
        Assert.Contains("visible", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("hidden", raw, StringComparison.Ordinal);
        Assert.DoesNotContain(Value, raw, StringComparison.Ordinal);
        var guarded = responses[0]["result"]!["structuredContent"]!["secrets"]!.AsArray().Single(s => s!["name"]!.GetValue<string>() == "guarded");
        Assert.True(guarded!["requiresApproval"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Errors_come_back_as_tool_errors_with_next_steps()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home, ("guarded", "guarded-value-1", [], true));

        var responses = await Converse(broker, "copilot",
            Call(1, "unspoken_run", """{"command":"whatever","env":{"X":"guarded"}}"""),
            Call(2, "unspoken_run", """{"command":"whatever","env":{"X":"missing"}}"""));

        Assert.True(responses[0]["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("unspoken approve", Text(responses[0]), StringComparison.Ordinal);
        Assert.Contains("unspoken set missing", Text(responses[1]), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Generate_tool_creates_secret_without_revealing_it()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);

        var responses = await Converse(broker, "claude-code",
            Call(1, "unspoken_generate", """{"name":"db-password","length":40,"tags":["db"]}"""),
            Call(2, "unspoken_generate", """{"name":"db-password"}"""));

        Assert.False(responses[0]["result"]!["isError"]!.GetValue<bool>());
        Assert.True(responses[1]["result"]!["isError"]!.GetValue<bool>()); // can't overwrite
        using var vault = broker.OpenVault(writable: false);
        var value = vault.GetValueForInjection("db-password");
        Assert.Equal(40, value.Length);
        Assert.DoesNotContain(value, responses[0].ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Agent_name_falls_back_to_the_client_name()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        var server = new McpServer(broker, null,
            new StringReader("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"Claude Code"}}}""" + "\n"),
            TextWriter.Null);

        await server.RunAsync();

        Assert.Equal("claude-code", server.Agent);
    }
}

public class InstallerTests
{
    [Fact]
    public void Json_install_merges_without_losing_other_servers()
    {
        using var home = new TestHome();
        Directory.CreateDirectory(Path.Combine(home.Root, ".cursor"));
        var file = Path.Combine(home.Root, ".cursor", "mcp.json");
        File.WriteAllText(file, """
            {
              // comments are tolerated
              "mcpServers": { "github": { "command": "gh-mcp" } },
              "other": true,
            }
            """);

        McpInstaller.Install(McpInstaller.Find("cursor"), workspace: true, home.Root, null, @"C:\tools\unspoken.exe", null);

        var root = JsonNode.Parse(File.ReadAllText(file))!;
        Assert.Equal("gh-mcp", root["mcpServers"]!["github"]!["command"]!.GetValue<string>());
        Assert.Equal(@"C:\tools\unspoken.exe", root["mcpServers"]!["unspoken"]!["command"]!.GetValue<string>());
        Assert.Equal("cursor", root["mcpServers"]!["unspoken"]!["args"]![2]!.GetValue<string>());
        Assert.True(root["other"]!.GetValue<bool>());
        Assert.True(File.Exists(file + ".unspoken.bak"));
    }

    [Fact]
    public void Vscode_uses_the_servers_key_with_stdio_type_and_passes_unspoken_home()
    {
        using var home = new TestHome();

        var path = McpInstaller.Install(McpInstaller.Find("vscode"), workspace: true, home.Root, "my-copilot", "unspoken", @"D:\vaults\team");

        var server = JsonNode.Parse(File.ReadAllText(path))!["servers"]!["unspoken"]!;
        Assert.Equal("stdio", server["type"]!.GetValue<string>());
        Assert.Equal("my-copilot", server["args"]![2]!.GetValue<string>());
        Assert.Equal(@"D:\vaults\team", server["env"]!["UNSPOKEN_HOME"]!.GetValue<string>());
    }

    [Fact]
    public void Codex_toml_section_is_replaced_not_duplicated()
    {
        using var home = new TestHome();
        Directory.CreateDirectory(home.Root);
        var file = Path.Combine(home.Root, "config.toml");
        File.WriteAllText(file, """
            model = "o4"

            [mcp_servers.unspoken]
            command = 'old'

            [mcp_servers.other]
            command = 'x'
            """);
        var client = McpInstaller.Find("codex") with { UserFile = file };

        McpInstaller.Install(client, workspace: false, home.Root, null, @"C:\tools\unspoken.exe", null);
        McpInstaller.Install(client, workspace: false, home.Root, null, @"C:\tools\unspoken.exe", null);

        var text = File.ReadAllText(file);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(text, @"\[mcp_servers\.unspoken\]"));
        Assert.Contains(@"command = 'C:\tools\unspoken.exe'", text, StringComparison.Ordinal);
        Assert.Contains("[mcp_servers.other]", text, StringComparison.Ordinal);
        Assert.DoesNotContain("'old'", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_client_lists_known_ones()
    {
        var ex = Assert.Throws<UnspokenException>(() => McpInstaller.Find("notepad"));
        Assert.Contains("claude-code", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Visual Studio Code", "visual-studio-code")]
    [InlineData("  Claude Code ", "claude-code")]
    [InlineData("", null)]
    public void Agent_names_are_normalized(string raw, string? expected) =>
        Assert.Equal(expected, AgentName.Normalize(raw));
}
