using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Minimal MCP server (JSON-RPC 2.0 over stdio, newline-delimited). No tool ever returns a secret value.
/// Policy enforcement is shared with the shell path through <see cref="SecretBroker"/>.
/// </summary>
internal sealed class McpServer(SecretBroker broker, string? agentFromConfig, TextReader input, TextWriter output,
    Func<string, bool>? openApprovalWindow = null)
{
    public const string LatestProtocol = "2025-06-18";
    private static readonly string[] SupportedProtocols = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
    private const int MaxStdout = 32_000;
    private const int MaxStderr = 16_000;

    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private string _agent = agentFromConfig ?? AgentName.Default;

    public string Agent => _agent;

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        var inflight = new List<Task>();
        while (await input.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            JsonObject? message;
            try
            {
                message = JsonNode.Parse(line) as JsonObject;
            }
            catch (JsonException)
            {
                await SendErrorAsync(null, -32700, "Parse error").ConfigureAwait(false);
                continue;
            }

            if (message is null || !TryGetString(message["method"], out var method))
            {
                continue; // responses to our (non-existent) requests, or junk
            }

            var id = message["id"];
            if (id is null)
            {
                continue; // notification (initialized, cancelled, ...)
            }

            inflight.RemoveAll(t => t.IsCompleted);
            inflight.Add(HandleAsync(id.DeepClone(), method, message["params"] as JsonObject, cancellationToken));
        }

        await Task.WhenAll(inflight).ConfigureAwait(false);
    }

    private async Task HandleAsync(JsonNode id, string method, JsonObject? parameters, CancellationToken cancellationToken)
    {
        try
        {
            JsonNode result = method switch
            {
                "initialize" => Initialize(parameters),
                "ping" => new JsonObject(),
                "tools/list" => new JsonObject { ["tools"] = JsonNode.Parse(ToolDefinitions) },
                "tools/call" => await CallToolAsync(parameters, cancellationToken).ConfigureAwait(false),
                _ => throw new McpException(-32601, $"Method not found: {method}"),
            };
            await SendAsync(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result }).ConfigureAwait(false);
        }
        catch (McpException ex)
        {
            await SendErrorAsync(id, ex.Code, ex.Message).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await SendErrorAsync(id, -32603, $"Internal error ({ex.GetType().Name}).").ConfigureAwait(false);
        }
    }

    private JsonObject Initialize(JsonObject? parameters)
    {
        var requested = TryGetString(parameters?["protocolVersion"], out var v) ? v : null;
        if (agentFromConfig is null && parameters?["clientInfo"]?["name"] is { } clientName && TryGetString(clientName, out var cn))
        {
            _agent = AgentName.Normalize(cn) ?? AgentName.Default;
        }

        return new JsonObject
        {
            ["protocolVersion"] = requested is not null && SupportedProtocols.Contains(requested) ? requested : LatestProtocol,
            ["capabilities"] = new JsonObject { ["tools"] = new JsonObject { ["listChanged"] = false } },
            ["serverInfo"] = new JsonObject { ["name"] = "unspoken", ["title"] = "Unspoken", ["version"] = App.Version },
            ["instructions"] = Help.McpInstructions,
        };
    }

    private async Task<JsonNode> CallToolAsync(JsonObject? parameters, CancellationToken cancellationToken)
    {
        if (!TryGetString(parameters?["name"], out var tool))
        {
            throw new McpException(-32602, "Missing tool name.");
        }

        var args = parameters?["arguments"] as JsonObject ?? [];
        try
        {
            return tool switch
            {
                "unspoken_status" => StatusTool(),
                "unspoken_list" => ListTool(args),
                "unspoken_run" => await RunToolAsync(args, cancellationToken).ConfigureAwait(false),
                "unspoken_generate" => GenerateTool(args),
                _ => throw new McpException(-32602, $"Unknown tool: {tool}"),
            };
        }
        catch (UnspokenException ex)
        {
            return ToolResult($"{ex.Message} [unspoken exit code {(int)ex.Code}: {ex.Code}]", structured: null, isError: true);
        }
    }

    private JsonNode StatusTool()
    {
        var status = broker.GetStatus(App.Version);
        var structured = JsonSerializer.SerializeToNode(status, UnspokenJson.Default.StatusInfo)!.AsObject();
        structured["agent"] = _agent;
        var text = !status.Initialized ? "No vault yet. Ask the user to run 'unspoken setup' in their own terminal."
            : !status.Unlocked ? "The vault is locked. Ask the user to run 'unspoken unlock' in their own terminal."
            : $"Unlocked until {status.UnlockedUntil:u}. {status.SecretCount} secrets. You are agent '{_agent}'.";
        return ToolResult(text, structured);
    }

    private JsonNode ListTool(JsonObject args)
    {
        var tag = TryGetString(args["tag"], out var t) ? t : null;
        using var vault = broker.OpenVault(writable: false);
        var secrets = new JsonArray();
        var lines = new StringBuilder();
        foreach (var info in vault.List(tag).Where(i => vault.IsVisibleTo(_agent, i.Name)))
        {
            var approval = vault.RequiresApproval(_agent, info.Name);
            var item = new JsonObject
            {
                ["name"] = info.Name,
                ["envVar"] = SecretName.ToEnvVar(info.Name),
                ["tags"] = new JsonArray(info.Tags.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray()),
                ["requiresApproval"] = approval,
            };
            if (info.Description is not null)
            {
                item["description"] = info.Description;
            }

            secrets.Add((JsonNode)item);
            lines.Append("- ").Append(info.Name)
                .Append(info.Tags.Count > 0 ? $" [{string.Join(", ", info.Tags)}]" : "")
                .Append(approval ? " (needs human approval)" : "")
                .Append(info.Description is null ? "" : $": {info.Description}")
                .AppendLine();
        }

        var text = secrets.Count == 0 ? "No secrets available to you." : lines.ToString().TrimEnd();
        return ToolResult(text, new JsonObject { ["secrets"] = secrets });
    }

    private async Task<JsonNode> RunToolAsync(JsonObject args, CancellationToken cancellationToken)
    {
        if (!TryGetString(args["command"], out var command) || string.IsNullOrWhiteSpace(command))
        {
            throw new UnspokenException("'command' is required.", ExitCode.Usage);
        }

        var arguments = StringArray(args["args"]);
        var tags = StringArray(args["tags"]);
        var bindings = new List<EnvBinding>();
        if (args["env"] is JsonObject env)
        {
            foreach (var (envVar, secret) in env)
            {
                if (!TryGetString(secret, out var secretName))
                {
                    throw new UnspokenException($"env.{envVar} must be a secret name (string).", ExitCode.Usage);
                }

                bindings.Add(new EnvBinding(envVar, secretName));
            }
        }

        var cwd = TryGetString(args["cwd"], out var c) ? c : null;
        var timeout = args["timeoutSeconds"] is JsonValue tv && tv.TryGetValue<int>(out var secs) ? Math.Clamp(secs, 1, 1800) : 120;

        var prepared = await ApprovalFlow.PrepareAsync(broker, _agent, bindings, tags, Path.GetFileName(command),
            openApprovalWindow, cancellationToken).ConfigureAwait(false);
        var stdout = new TailBuffer(MaxStdout);
        var stderr = new TailBuffer(MaxStderr);
        var result = await SecretRunner.RunAsync(command, arguments, prepared.Environment, prepared.Redactions, stdout, stderr,
            new RunOptions { InheritStdin = false, WorkingDirectory = cwd, Timeout = TimeSpan.FromSeconds(timeout) },
            cancellationToken).ConfigureAwait(false);

        var outText = stdout.ToString();
        var errText = stderr.ToString();
        var text = new StringBuilder()
            .Append("exit code: ").Append(result.ExitCode)
            .Append(result.TimedOut ? $" (timed out after {timeout}s and was stopped)" : "")
            .Append(prepared.Secrets.Count > 0 ? $"\ninjected: {string.Join(", ", prepared.Secrets)}" : "")
            .Append("\n--- stdout ---\n").Append(outText)
            .Append("\n--- stderr ---\n").Append(errText)
            .ToString();

        return ToolResult(text, new JsonObject
        {
            ["exitCode"] = result.ExitCode,
            ["timedOut"] = result.TimedOut,
            ["stdout"] = outText,
            ["stderr"] = errText,
            ["injected"] = new JsonArray(prepared.Secrets.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray()),
        }, isError: result.TimedOut);
    }

    private JsonNode GenerateTool(JsonObject args)
    {
        if (!TryGetString(args["name"], out var name))
        {
            throw new UnspokenException("'name' is required.", ExitCode.Usage);
        }

        var length = args["length"] is JsonValue lv && lv.TryGetValue<int>(out var l) ? l : 32;
        var charset = TryGetString(args["charset"], out var cs) ? cs : "alnum";
        var description = TryGetString(args["description"], out var d) ? d : null;
        var sensitive = args["sensitive"] is JsonValue sv && sv.TryGetValue<bool>(out var sb) && sb;

        var info = broker.Generate(_agent, name, length, charset, StringArray(args["tags"]), description, sensitive);
        var envVar = SecretName.ToEnvVar(info.Name);
        return ToolResult(
            $"Created secret '{info.Name}' ({length} random characters; nobody has seen it). " +
            $"Use it with unspoken_run, e.g. env {{\"{envVar}\": \"{info.Name}\"}}.",
            new JsonObject { ["name"] = info.Name, ["envVar"] = envVar, ["sensitive"] = info.Sensitive });
    }

    private static JsonObject ToolResult(string text, JsonObject? structured, bool isError = false)
    {
        var result = new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }),
            ["isError"] = isError,
        };
        if (structured is not null)
        {
            result["structuredContent"] = structured;
        }

        return result;
    }

    private static List<string> StringArray(JsonNode? node) =>
        node is JsonArray array
            ? array.Select(n => TryGetString(n, out var s) ? s : throw new UnspokenException("Expected an array of strings.", ExitCode.Usage)).ToList()
            : [];

    private static bool TryGetString(JsonNode? node, out string value)
    {
        if (node is JsonValue v && v.TryGetValue<string>(out var s))
        {
            value = s;
            return true;
        }

        value = "";
        return false;
    }

    private Task SendErrorAsync(JsonNode? id, int code, string message) =>
        SendAsync(new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id,
            ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
        });

    private async Task SendAsync(JsonObject message)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            message.WriteTo(writer);
        }

        var line = Encoding.UTF8.GetString(buffer.ToArray());
        await _writeLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await output.WriteAsync(line + "\n").ConfigureAwait(false);
            await output.FlushAsync().ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private sealed class McpException(int code, string message) : Exception(message)
    {
        public int Code { get; } = code;
    }

    private const string ToolDefinitions = """
        [
          {
            "name": "unspoken_status",
            "title": "Secret vault status",
            "description": "Check whether the Unspoken secret vault is set up and unlocked. Never returns secret values.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
          },
          {
            "name": "unspoken_list",
            "title": "List available secrets",
            "description": "List the secrets you may use: names, suggested env var names, tags, and whether human approval is needed. Never returns values.",
            "inputSchema": {
              "type": "object",
              "properties": { "tag": { "type": "string", "description": "Only secrets with this tag" } }
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
          },
          {
            "name": "unspoken_run",
            "title": "Run a command with secrets",
            "description": "Run a program with secrets injected as environment variables. You never see the values: they are masked as [unspoken:NAME] in the returned output. Use this instead of reading .env files or asking the user for credentials. The program runs directly, without a shell; for shell features use command 'bash' with args ['-c', '...'] or 'pwsh' with ['-Command', '...'] and reference secrets as env vars ($VAR, $env:VAR, %VAR%). Never put secret values in args.",
            "inputSchema": {
              "type": "object",
              "properties": {
                "command": { "type": "string", "description": "Executable, e.g. python, node, npm, psql, curl, git" },
                "args": { "type": "array", "items": { "type": "string" }, "description": "Arguments (never secret values)" },
                "env": {
                  "type": "object",
                  "additionalProperties": { "type": "string" },
                  "description": "ENV_VAR_NAME -> secret name, e.g. {\"PGPASSWORD\": \"prod-db\"}"
                },
                "tags": { "type": "array", "items": { "type": "string" }, "description": "Also inject every allowed secret with these tags, as UPPER_SNAKE_CASE env vars" },
                "cwd": { "type": "string", "description": "Working directory (default: the server's working directory)" },
                "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 1800, "default": 120 }
              },
              "required": ["command"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
          },
          {
            "name": "unspoken_generate",
            "title": "Generate a new secret",
            "description": "Create a new random secret (password, token, signing key) that nobody ever sees, then use it via unspoken_run. Cannot overwrite existing secrets.",
            "inputSchema": {
              "type": "object",
              "properties": {
                "name": { "type": "string", "description": "Letters, digits, _ . - (max 64)" },
                "length": { "type": "integer", "minimum": 8, "maximum": 512, "default": 32 },
                "charset": { "type": "string", "enum": ["alnum", "symbols", "hex"], "default": "alnum" },
                "tags": { "type": "array", "items": { "type": "string" } },
                "description": { "type": "string" },
                "sensitive": { "type": "boolean", "default": false, "description": "Require human approval for every future use" }
              },
              "required": ["name"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
          }
        ]
        """;
}
