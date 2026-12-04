using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli;

internal enum McpConfigFormat
{
    VsCodeServers, // { "servers": { name: { "type": "stdio", ... } } }
    McpServers,    // { "mcpServers": { name: { ... } } }
    CodexToml,     // [mcp_servers.name]
}

internal sealed record McpClient(
    string Id,
    string Title,
    string Agent,
    McpConfigFormat Format,
    string? WorkspaceFile,
    string? UserFile,
    string? DetectPath);

/// <summary>Registers 'unspoken mcp' with AI clients by merging into their existing config files.</summary>
internal static class McpInstaller
{
    public const string ServerName = "unspoken";

    public static IReadOnlyList<McpClient> Clients()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var appData = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : OperatingSystem.IsMacOS()
                ? Path.Combine(home, "Library", "Application Support")
                : Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } xdg ? xdg : Path.Combine(home, ".config");
        return Clients(UnspokenPaths.CurrentOs, home, appData);
    }

    /// <summary>Client config locations for a given OS ("windows", "macos", "linux").</summary>
    internal static IReadOnlyList<McpClient> Clients(string os, string home, string appData)
    {
        // Claude Desktop exists on Windows and macOS only.
        var claudeDesktop = os is "windows" or "macos";
        return
        [
            new("vscode", "VS Code (GitHub Copilot)", "copilot", McpConfigFormat.VsCodeServers,
                Path.Combine(".vscode", "mcp.json"), Path.Combine(appData, "Code", "User", "mcp.json"), Path.Combine(appData, "Code", "User")),
            new("claude-code", "Claude Code", "claude-code", McpConfigFormat.McpServers,
                ".mcp.json", Path.Combine(home, ".claude.json"), Path.Combine(home, ".claude")),
            new("claude-desktop", "Claude Desktop", "claude-desktop", McpConfigFormat.McpServers,
                null, claudeDesktop ? Path.Combine(appData, "Claude", "claude_desktop_config.json") : null,
                claudeDesktop ? Path.Combine(appData, "Claude") : null),
            new("cursor", "Cursor", "cursor", McpConfigFormat.McpServers,
                Path.Combine(".cursor", "mcp.json"), Path.Combine(home, ".cursor", "mcp.json"), Path.Combine(home, ".cursor")),
            new("gemini", "Gemini CLI", "gemini", McpConfigFormat.McpServers,
                Path.Combine(".gemini", "settings.json"), Path.Combine(home, ".gemini", "settings.json"), Path.Combine(home, ".gemini")),
            new("windsurf", "Windsurf", "windsurf", McpConfigFormat.McpServers,
                null, Path.Combine(home, ".codeium", "windsurf", "mcp_config.json"), Path.Combine(home, ".codeium", "windsurf")),
            new("codex", "OpenAI Codex CLI", "codex", McpConfigFormat.CodexToml,
                null, Path.Combine(home, ".codex", "config.toml"), Path.Combine(home, ".codex")),
        ];
    }

    public static McpClient Find(string id) =>
        Clients().FirstOrDefault(c => c.Id.Equals(id, StringComparison.OrdinalIgnoreCase))
        ?? throw new UnspokenException(
            $"Unknown client '{id}'. Known: {string.Join(", ", Clients().Select(c => c.Id))}. Others: 'unspoken mcp config' prints a generic snippet.",
            ExitCode.Usage);

    public static bool IsDetected(McpClient client) =>
        client.DetectPath is { } p && (Directory.Exists(p) || File.Exists(p));

    /// <summary>Path to launch, preferring the installed single-file binary over 'dotnet unspoken.dll'.</summary>
    public static string ServerCommand()
    {
        if (Service.ServiceSettings.Installed() is { } hardened)
        {
            return hardened.ClientPath; // root-owned: an agent can't swap the program your AI tool starts
        }

        var exe = Environment.ProcessPath;
        return exe is null || Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            ? "unspoken"
            : exe;
    }

    /// <summary>Writes the config and returns the file path.</summary>
    public static string Install(McpClient client, bool workspace, string workspaceDir, string? agentOverride, string command,
        string? unspokenHome)
    {
        var relative = workspace ? client.WorkspaceFile : client.UserFile;
        if (relative is null)
        {
            throw new UnspokenException(
                $"{client.Title} has no {(workspace ? "workspace" : "user")}-level config on this OS. Try --scope {(workspace ? "user" : "workspace")}.",
                ExitCode.Usage);
        }

        var path = workspace ? Path.Combine(workspaceDir, relative) : relative;
        var args = new[] { "mcp", "--agent", agentOverride ?? client.Agent };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        if (File.Exists(path))
        {
            File.Copy(path, path + ".unspoken.bak", overwrite: true);
        }

        if (client.Format == McpConfigFormat.CodexToml)
        {
            WriteToml(path, command, args, unspokenHome);
        }
        else
        {
            WriteJson(path, client.Format, command, args, unspokenHome);
        }

        return path;
    }

    public static string GenericSnippet(string command, string agent, string? unspokenHome) =>
        ToJson(new JsonObject { ["mcpServers"] = new JsonObject { [ServerName] = ServerEntry(McpConfigFormat.McpServers, command, ["mcp", "--agent", agent], unspokenHome) } });

    private static void WriteJson(string path, McpConfigFormat format, string command, string[] args, string? unspokenHome)
    {
        var root = File.Exists(path) ? ReadJsonObject(path) : [];
        var key = format == McpConfigFormat.VsCodeServers ? "servers" : "mcpServers";
        if (root[key] is not JsonObject servers)
        {
            servers = [];
            root[key] = servers;
        }

        servers[ServerName] = ServerEntry(format, command, args, unspokenHome);
        File.WriteAllText(path, ToJson(root) + Environment.NewLine);
    }

    /// <summary>Reads a JSON(C) config file (comments and trailing commas allowed).</summary>
    public static JsonObject ReadJsonObject(string path)
    {
        var text = Host.Current.ReadUserFile(path);
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        try
        {
            return JsonNode.Parse(text, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            }) as JsonObject ?? throw new UnspokenException($"{path} is not a JSON object.");
        }
        catch (JsonException)
        {
            throw new UnspokenException($"Couldn't parse {path}; fix it or add the snippet from 'unspoken mcp config' by hand.");
        }
    }

    /// <summary>
    /// After a gateway import: removes the imported servers, makes sure Unspoken is listed, and writes a backup in
    /// which the moved tokens are replaced by {{secret:NAME}} placeholders (a plain backup would keep them on disk).
    /// </summary>
    public static void RewriteForGateway(string path, IEnumerable<string> removeServers, string agent, string command, string? unspokenHome,
        JsonObject sanitizedBackup)
    {
        var root = ReadJsonObject(path);
        var format = root["servers"] is JsonObject ? McpConfigFormat.VsCodeServers : McpConfigFormat.McpServers;
        var key = format == McpConfigFormat.VsCodeServers ? "servers" : "mcpServers";
        if (root[key] is not JsonObject servers)
        {
            servers = [];
            root[key] = servers;
        }

        foreach (var name in removeServers)
        {
            servers.Remove(name);
        }

        if (!servers.ContainsKey(ServerName))
        {
            servers[ServerName] = ServerEntry(format, command, ["mcp", "--agent", agent], unspokenHome);
        }

        Host.Current.WriteUserFile(path + ".unspoken.bak", ToJson(sanitizedBackup) + Environment.NewLine);
        Host.Current.WriteUserFile(path, ToJson(root) + Environment.NewLine);
    }

    /// <summary>Agent name for a config file, from where it lives.</summary>
    public static string GuessAgent(string path)
    {
        var p = path.Replace('\\', '/').ToLowerInvariant();
        return p switch
        {
            _ when p.Contains("/.vscode/", StringComparison.Ordinal) || p.Contains("/code/user/", StringComparison.Ordinal) => "copilot",
            _ when p.Contains("/.cursor/", StringComparison.Ordinal) => "cursor",
            _ when p.Contains("/.gemini/", StringComparison.Ordinal) => "gemini",
            _ when p.Contains("claude_desktop", StringComparison.Ordinal) => "claude-desktop",
            _ when p.EndsWith("/.mcp.json", StringComparison.Ordinal) || p.EndsWith(".claude.json", StringComparison.Ordinal) => "claude-code",
            _ when p.Contains("windsurf", StringComparison.Ordinal) => "windsurf",
            _ => "agent",
        };
    }

    private static JsonObject ServerEntry(McpConfigFormat format, string command, string[] args, string? unspokenHome)
    {
        var entry = new JsonObject();
        if (format == McpConfigFormat.VsCodeServers)
        {
            entry["type"] = "stdio";
        }

        entry["command"] = command;
        entry["args"] = new JsonArray(args.Select(a => (JsonNode)JsonValue.Create(a)!).ToArray());
        if (unspokenHome is not null)
        {
            entry["env"] = new JsonObject { ["UNSPOKEN_HOME"] = unspokenHome };
        }

        return entry;
    }

    private static void WriteToml(string path, string command, string[] args, string? unspokenHome)
    {
        const string header = "[mcp_servers." + ServerName + "]";
        var kept = new List<string>();
        var skipping = false;
        foreach (var line in File.Exists(path) ? File.ReadAllLines(path) : [])
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith('['))
            {
                skipping = trimmed.Equals(header, StringComparison.Ordinal)
                           || trimmed.StartsWith("[mcp_servers." + ServerName + ".", StringComparison.Ordinal);
            }

            if (!skipping)
            {
                kept.Add(line);
            }
        }

        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1]))
        {
            kept.RemoveAt(kept.Count - 1);
        }

        if (kept.Count > 0)
        {
            kept.Add("");
        }

        kept.Add(header);
        kept.Add($"command = {TomlString(command)}");
        kept.Add($"args = [{string.Join(", ", args.Select(TomlString))}]");
        if (unspokenHome is not null)
        {
            kept.Add($"env = {{ UNSPOKEN_HOME = {TomlString(unspokenHome)} }}");
        }

        File.WriteAllText(path, string.Join(Environment.NewLine, kept) + Environment.NewLine);
    }

    private static string TomlString(string value) =>
        value.Contains('\'', StringComparison.Ordinal)
            ? "\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\""
            : "'" + value + "'"; // literal string: no escaping needed for Windows paths

    private static string ToJson(JsonNode node)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            node.WriteTo(writer);
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }
}

internal static class McpCommand
{
    public static async Task<int> RunAsync(Context ctx, string[] rest)
    {
        if (rest.Length > 0 && !rest[0].StartsWith('-'))
        {
            var sub = rest[0].ToLowerInvariant();
            var args = rest[1..];
            return sub switch
            {
                "install" => Install(args),
                "config" => Config(args),
                "clients" => ListClients(),
                _ => throw new UnspokenException(Usage, ExitCode.Usage),
            };
        }

        var a = ParsedArgs.Parse(rest, ["--agent"], ["--no-gateway"]);
        var agent = a.Get("--agent") is { } given
            ? AgentName.Normalize(given) ?? throw new UnspokenException("Invalid --agent name.", ExitCode.Usage)
            : AgentName.Normalize(Environment.GetEnvironmentVariable("UNSPOKEN_AGENT"));

        // stdout is the protocol channel: route any stray Console output to stderr.
        var protocolOut = new StreamWriter(Host.Current.OpenStdout(), new UTF8Encoding(false)) { AutoFlush = true };
        Console.SetOut(Console.Error);
        using var protocolIn = new StreamReader(Host.Current.OpenStdin(), new UTF8Encoding(false));
        Terminal.Info($"unspoken MCP server {App.Version} ready (agent: {agent ?? "from client name"}).");

        await using var gateway = a.Has("--no-gateway") ? null : new McpGateway(ctx.Broker);
        await new McpServer(ctx.Broker, agent, protocolIn, protocolOut, gateway: gateway).RunAsync().ConfigureAwait(false);
        return 0;
    }

    private static int Install(string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--scope", "--agent", "--dir"], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var client = McpInstaller.Find(a.Positionals[0]);
        var scope = (a.Get("--scope") ?? "user").ToLowerInvariant();
        if (scope is not ("user" or "workspace"))
        {
            throw new UnspokenException("--scope must be 'user' or 'workspace'.", ExitCode.Usage);
        }

        var agent = a.Get("--agent") is { } given ? AgentName.Normalize(given) : null;
        var path = McpInstaller.Install(client, scope == "workspace", a.Get("--dir") ?? Directory.GetCurrentDirectory(), agent,
            McpInstaller.ServerCommand(), Environment.GetEnvironmentVariable("UNSPOKEN_HOME"));

        Terminal.Info($"Connected {client.Title} -> {path}");
        Terminal.Info($"Agent name: '{agent ?? client.Agent}' (restrict it with: unspoken policy set {agent ?? client.Agent} ...)");
        Terminal.Info("Restart or reload the client to pick up the new MCP server.");
        return 0;
    }

    private static int Config(string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--agent"], []);
        Console.WriteLine(McpInstaller.GenericSnippet(McpInstaller.ServerCommand(), AgentName.Normalize(a.Get("--agent")) ?? "my-agent",
            Environment.GetEnvironmentVariable("UNSPOKEN_HOME")));
        return 0;
    }

    private static int ListClients()
    {
        foreach (var c in McpInstaller.Clients())
        {
            var scopes = string.Join("/", new[] { c.UserFile is null ? null : "user", c.WorkspaceFile is null ? null : "workspace" }
                .Where(s => s is not null));
            Console.WriteLine($"{c.Id,-15} {c.Title,-26} {(McpInstaller.IsDetected(c) ? "detected" : "-"),-9} scopes: {scopes}");
        }

        return 0;
    }

    private const string Usage = """
        Usage:
          unspoken mcp [--agent name]                         Run the MCP server (stdio). AI clients start this for you.
          unspoken mcp install <client> [--scope user|workspace] [--agent name] [--dir path]
          unspoken mcp clients                                Supported clients and which are detected
          unspoken mcp config [--agent name]                  Print a generic mcpServers JSON snippet
        """;
}
