using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>A JSON-RPC connection to a downstream MCP server.</summary>
internal interface IMcpConnection : IAsyncDisposable
{
    bool IsAlive { get; }

    Task<JsonNode?> RequestAsync(string method, JsonNode? parameters, CancellationToken cancellationToken);

    Task NotifyAsync(string method, JsonNode? parameters);
}

/// <summary>An error returned by a downstream MCP server.</summary>
internal sealed class McpRemoteException(int code, string message) : Exception(message)
{
    public int Code { get; } = code;
}

/// <summary>MCP client over a child process's stdio (newline-delimited JSON-RPC 2.0).</summary>
internal sealed class StdioMcpConnection : IMcpConnection
{
    private readonly string _name;
    private readonly Process _process;
    private readonly IReadOnlyList<KeyValuePair<string, string>> _redactions;
    private readonly ConcurrentDictionary<long, TaskCompletionSource<JsonNode?>> _pending = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private long _nextId;

    private StdioMcpConnection(string name, Process process, IReadOnlyList<KeyValuePair<string, string>> redactions)
    {
        _name = name;
        _process = process;
        _redactions = redactions;
        _ = Task.Run(ReadLoopAsync);
        _ = Task.Run(StderrLoopAsync);
    }

    public bool IsAlive
    {
        get
        {
            try
            {
                return !_process.HasExited;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    public static StdioMcpConnection Start(string name, string command, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env,
        string? cwd, IReadOnlyList<KeyValuePair<string, string>> redactions)
    {
        var psi = new ProcessStartInfo(SecretRunner.ResolveExecutable(command))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = cwd ?? "",
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (key, value) in env)
        {
            psi.Environment[key] = value;
        }

        try
        {
            var process = Process.Start(psi) ?? throw new UnspokenException($"Could not start '{command}'.");
            return new StdioMcpConnection(name, process, redactions);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new UnspokenException($"Could not start '{command}' for gateway server '{name}'. Is it installed and on PATH?", ExitCode.NotFound);
        }
    }

    public async Task<JsonNode?> RequestAsync(string method, JsonNode? parameters, CancellationToken cancellationToken)
    {
        var id = Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<JsonNode?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = completion;
        await WriteAsync(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = method, ["params"] = parameters }).ConfigureAwait(false);

        await using var registration = cancellationToken.Register(() =>
        {
            if (_pending.TryRemove(id, out var pending))
            {
                pending.TrySetCanceled(cancellationToken);
                _ = NotifyAsync("notifications/cancelled", new JsonObject { ["requestId"] = id, ["reason"] = "cancelled by unspoken gateway" });
            }
        }).ConfigureAwait(false);

        return await completion.Task.ConfigureAwait(false);
    }

    public Task NotifyAsync(string method, JsonNode? parameters) =>
        WriteAsync(new JsonObject { ["jsonrpc"] = "2.0", ["method"] = method, ["params"] = parameters });

    public async ValueTask DisposeAsync()
    {
        try
        {
            _process.StandardInput.Close();
            if (!_process.WaitForExit(TimeSpan.FromSeconds(2)))
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            // Already gone.
        }

        _process.Dispose();
        FailAll();
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private async Task WriteAsync(JsonObject message)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            message.WriteTo(writer);
        }

        await _writeLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await _process.StandardInput.WriteLineAsync(Encoding.UTF8.GetString(buffer.ToArray())).ConfigureAwait(false);
            await _process.StandardInput.FlushAsync().ConfigureAwait(false);
        }
        catch (IOException)
        {
            throw new UnspokenException($"Gateway server '{_name}' is not running.");
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            while (await _process.StandardOutput.ReadLineAsync().ConfigureAwait(false) is { } line)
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
                    continue; // servers sometimes print junk to stdout
                }

                if (message is null)
                {
                    continue;
                }

                var hasMethod = message["method"] is not null;
                if (!hasMethod && message["id"] is JsonValue idValue && idValue.TryGetValue<long>(out var id) && _pending.TryRemove(id, out var completion))
                {
                    if (message["error"] is JsonObject error)
                    {
                        var code = error["code"] is JsonValue c && c.TryGetValue<int>(out var ci) ? ci : -32603;
                        var text = error["message"] is JsonValue m && m.TryGetValue<string>(out var ms) ? ms : "error";
                        completion.TrySetException(new McpRemoteException(code, StreamRedactor.Redact(text, _redactions)));
                    }
                    else
                    {
                        completion.TrySetResult(message["result"]?.DeepClone());
                    }
                }
                else if (hasMethod && message["id"] is { } requestId)
                {
                    // Server -> client requests (ping, sampling, roots, elicitation): answer ping, refuse the rest.
                    var isPing = message["method"] is JsonValue mv && mv.TryGetValue<string>(out var method) && method == "ping";
                    await WriteAsync(isPing
                        ? new JsonObject { ["jsonrpc"] = "2.0", ["id"] = requestId.DeepClone(), ["result"] = new JsonObject() }
                        : new JsonObject
                        {
                            ["jsonrpc"] = "2.0",
                            ["id"] = requestId.DeepClone(),
                            ["error"] = new JsonObject { ["code"] = -32601, ["message"] = "Not supported by the Unspoken gateway." },
                        }).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException or UnspokenException)
        {
            // Process gone.
        }

        FailAll();
    }

    private async Task StderrLoopAsync()
    {
        try
        {
            while (await _process.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                await Console.Error.WriteLineAsync($"[{_name}] {StreamRedactor.Redact(line, _redactions)}").ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // Process gone.
        }
    }

    private void FailAll()
    {
        foreach (var id in _pending.Keys)
        {
            if (_pending.TryRemove(id, out var completion))
            {
                completion.TrySetException(new UnspokenException($"Gateway server '{_name}' stopped."));
            }
        }
    }
}
