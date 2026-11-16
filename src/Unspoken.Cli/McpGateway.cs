using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli;

internal delegate Task<IMcpConnection> McpConnector(string server, DownstreamServer config, IReadOnlyDictionary<string, string> env,
    IReadOnlyList<string> args, IReadOnlyDictionary<string, string> headers, IReadOnlyList<KeyValuePair<string, string>> redactions,
    CancellationToken cancellationToken);

/// <summary>
/// Fronts the user's other MCP servers: starts them with secrets from the vault (so no tokens live in mcp.json),
/// exposes their tools as "server__tool", applies per-tool policy/approval, and masks every response.
/// </summary>
internal sealed class McpGateway(SecretBroker broker, McpConnector? connector = null) : IAsyncDisposable
{
    public const string Separator = "__";
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan CallTimeout = TimeSpan.FromMinutes(5);

    private readonly Dictionary<string, Running> _running = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _problems = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _lock = new(1, 1);

    public IReadOnlyDictionary<string, string> Problems => _problems;

    public IReadOnlyList<string> RunningServers => _running.Keys.ToList();

    /// <summary>All downstream tools: (server, original tool definition).</summary>
    public IEnumerable<(string Server, JsonObject Tool)> Tools =>
        _running.SelectMany(kv => kv.Value.Tools.Select(t => (kv.Key, t)));

    public static bool TrySplit(string toolName, out string server, out string tool)
    {
        var i = toolName.IndexOf(Separator, StringComparison.Ordinal);
        server = i > 0 ? toolName[..i] : "";
        tool = i > 0 ? toolName[(i + Separator.Length)..] : "";
        return i > 0 && tool.Length > 0;
    }

    /// <summary>Starts configured servers that aren't running. Returns true if the set of tools changed.</summary>
    public async Task<bool> EnsureStartedAsync(CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            List<string> wanted;
            try
            {
                using var vault = broker.OpenVault(writable: false);
                wanted = vault.Downstreams.Where(kv => kv.Value.Enabled).Select(kv => kv.Key).ToList();
                _problems.Remove("*");
            }
            catch (UnspokenException ex)
            {
                _problems["*"] = ex.Message;
                return false;
            }

            var changed = false;
            foreach (var stale in _running.Keys.Except(wanted, StringComparer.OrdinalIgnoreCase).ToList())
            {
                await _running[stale].Connection.DisposeAsync().ConfigureAwait(false);
                _running.Remove(stale);
                changed = true;
            }

            foreach (var name in wanted)
            {
                if (_running.TryGetValue(name, out var existing))
                {
                    if (existing.Connection.IsAlive)
                    {
                        continue;
                    }

                    await existing.Connection.DisposeAsync().ConfigureAwait(false);
                    _running.Remove(name);
                }

                try
                {
                    _running[name] = await StartAsync(name, cancellationToken).ConfigureAwait(false);
                    _problems.Remove(name);
                    changed = true;
                }
                catch (Exception ex) when (ex is UnspokenException or McpRemoteException or IOException or OperationCanceledException)
                {
                    _problems[name] = ex is OperationCanceledException ? "did not answer within 30s" : ex.Message;
                }
            }

            return changed;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>Forwards a tool call (already authorized) and returns the downstream result with all secrets masked.</summary>
    public async Task<JsonNode> CallAsync(string server, string tool, JsonObject? arguments, CancellationToken cancellationToken)
    {
        if (_running.TryGetValue(server, out var expiring) && expiring.ExpiresAt is { } expires && expires <= DateTimeOffset.UtcNow.AddMinutes(2))
        {
            await expiring.Connection.DisposeAsync().ConfigureAwait(false); // reconnect: starting refreshes the token first
        }

        if (!_running.TryGetValue(server, out var running) || !running.Connection.IsAlive)
        {
            await EnsureStartedAsync(cancellationToken).ConfigureAwait(false);
            if (!_running.TryGetValue(server, out running))
            {
                throw new UnspokenException(
                    $"Gateway server '{server}' isn't running: {_problems.GetValueOrDefault(server) ?? _problems.GetValueOrDefault("*") ?? "not configured"}",
                    ExitCode.NotFound);
            }
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(CallTimeout);
        JsonNode? result;
        try
        {
            result = await running.Connection.RequestAsync("tools/call",
                new JsonObject { ["name"] = tool, ["arguments"] = arguments?.DeepClone() ?? new JsonObject() }, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UnspokenException($"'{server}.{tool}' did not answer within {(int)CallTimeout.TotalMinutes} minutes.");
        }

        // Mask the values this server was started with plus every local vault value (secrets may have been added since).
        var redactions = new List<KeyValuePair<string, string>>(running.Redactions);
        try
        {
            using var vault = broker.OpenVault(writable: false);
            redactions.AddRange(vault.AllValuesForRedaction());
        }
        catch (UnspokenException)
        {
            // Locked meanwhile: the start-time list still applies.
        }

        return Redact(result ?? new JsonObject(), redactions)!;
    }

    public static JsonNode? Redact(JsonNode? node, IReadOnlyList<KeyValuePair<string, string>> redactions) => node switch
    {
        JsonObject o => new JsonObject(o.Select(kv => new KeyValuePair<string, JsonNode?>(kv.Key, Redact(kv.Value, redactions)))),
        JsonArray a => new JsonArray(a.Select(v => Redact(v, redactions)).ToArray()),
        JsonValue v when v.TryGetValue<string>(out var s) => JsonValue.Create(StreamRedactor.Redact(s, redactions)),
        _ => node?.DeepClone(),
    };

    public async ValueTask DisposeAsync()
    {
        foreach (var running in _running.Values)
        {
            await running.Connection.DisposeAsync().ConfigureAwait(false);
        }

        _running.Clear();
    }

    private async Task<Running> StartAsync(string name, CancellationToken cancellationToken)
    {
        var (config, env, args, headers, redactions) = broker.ResolveDownstream(name);
        var connection = await (connector ?? DefaultConnector)(name, config, env, args, headers, redactions, cancellationToken).ConfigureAwait(false);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(StartTimeout);
            await connection.RequestAsync("initialize", new JsonObject
            {
                ["protocolVersion"] = McpServer.LatestProtocol,
                ["capabilities"] = new JsonObject(),
                ["clientInfo"] = new JsonObject { ["name"] = "unspoken-gateway", ["version"] = App.Version },
            }, timeout.Token).ConfigureAwait(false);
            await connection.NotifyAsync("notifications/initialized", null).ConfigureAwait(false);

            var tools = new List<JsonObject>();
            string? cursor = null;
            for (var page = 0; page < 20; page++)
            {
                var result = await connection.RequestAsync("tools/list",
                    cursor is null ? null : new JsonObject { ["cursor"] = cursor }, timeout.Token).ConfigureAwait(false);
                foreach (var tool in result?["tools"] as JsonArray ?? [])
                {
                    if (tool is JsonObject o && o["name"] is JsonValue n && n.TryGetValue<string>(out var toolName) && toolName.Length > 0)
                    {
                        tools.Add((JsonObject)o.DeepClone());
                    }
                }

                cursor = result?["nextCursor"] is JsonValue c && c.TryGetValue<string>(out var next) && next.Length > 0 ? next : null;
                if (cursor is null)
                {
                    break;
                }
            }

            return new Running(connection, tools, redactions, config.OAuth?.ExpiresAt);
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static Task<IMcpConnection> DefaultConnector(string server, DownstreamServer config, IReadOnlyDictionary<string, string> env,
        IReadOnlyList<string> args, IReadOnlyDictionary<string, string> headers, IReadOnlyList<KeyValuePair<string, string>> redactions,
        CancellationToken cancellationToken) =>
        Task.FromResult<IMcpConnection>(config.IsRemote
            ? config.Transport == "sse"
                ? new SseMcpConnection(server, new Uri(config.Url!), headers, redactions)
                : new HttpMcpConnection(server, new Uri(config.Url!), headers, redactions)
            : StdioMcpConnection.Start(server, config.Command, args, env, config.Cwd, redactions));

    private sealed record Running(IMcpConnection Connection, List<JsonObject> Tools, List<KeyValuePair<string, string>> Redactions,
        DateTimeOffset? ExpiresAt);
}
