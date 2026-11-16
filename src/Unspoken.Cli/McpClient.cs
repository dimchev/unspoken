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

/// <summary>
/// MCP client for the legacy HTTP+SSE transport (2024-11-05): a GET stream announces a POST endpoint ("endpoint" event);
/// requests are POSTed there and answers arrive on the stream. The endpoint must be on the configured URL's origin, since
/// the credential headers go to it.
/// </summary>
internal sealed class SseMcpConnection : IMcpConnection
{
    private const int MaxEventChars = 16_000_000;
    private static readonly TimeSpan EndpointTimeout = TimeSpan.FromSeconds(30);
    private readonly string _name;
    private readonly Uri _url;
    private readonly HttpClient _http;
    private readonly IReadOnlyDictionary<string, string> _headers;
    private readonly IReadOnlyList<KeyValuePair<string, string>> _redactions;
    private readonly ConcurrentDictionary<long, TaskCompletionSource<JsonNode?>> _pending = new();
    private readonly TaskCompletionSource<Uri> _endpoint = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _stop = new();
    private long _nextId;
    private volatile bool _closed;

    public SseMcpConnection(string name, Uri url, IReadOnlyDictionary<string, string> headers, IReadOnlyList<KeyValuePair<string, string>> redactions,
        HttpMessageHandler? handler = null)
    {
        _name = name;
        _url = url;
        _headers = headers;
        _redactions = redactions;
        _http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan };
        _ = Task.Run(ReadLoopAsync);
    }

    public bool IsAlive => !_closed;

    public async Task<JsonNode?> RequestAsync(string method, JsonNode? parameters, CancellationToken cancellationToken)
    {
        var id = Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<JsonNode?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = completion;
        await using var registration = cancellationToken.Register(() =>
        {
            if (_pending.TryRemove(id, out var pending))
            {
                pending.TrySetCanceled(cancellationToken);
            }
        }).ConfigureAwait(false);

        await PostAsync(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = method, ["params"] = parameters }, cancellationToken)
            .ConfigureAwait(false);
        return await completion.Task.ConfigureAwait(false);
    }

    public async Task NotifyAsync(string method, JsonNode? parameters)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await PostAsync(new JsonObject { ["jsonrpc"] = "2.0", ["method"] = method, ["params"] = parameters }, timeout.Token).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        _closed = true;
        await _stop.CancelAsync().ConfigureAwait(false);
        _http.Dispose();
        FailAll($"Gateway server '{_name}' stopped.");
    }

    private HttpRequestMessage NewRequest(HttpMethod method, Uri url)
    {
        var request = new HttpRequestMessage(method, url);
        try
        {
            foreach (var (name, value) in _headers)
            {
                request.Headers.Add(name, value);
            }
        }
        catch (FormatException)
        {
            request.Dispose();
            throw new UnspokenException($"A header for gateway server '{_name}' has an invalid value (check the secret it uses).");
        }

        return request;
    }

    private async Task PostAsync(JsonObject message, CancellationToken cancellationToken)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        wait.CancelAfter(EndpointTimeout);
        Uri endpoint;
        try
        {
            endpoint = await _endpoint.Task.WaitAsync(wait.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UnspokenException($"Gateway server '{_name}' didn't announce its message endpoint.");
        }

        using var request = NewRequest(HttpMethod.Post, endpoint);
        request.Content = new StringContent(message.ToJsonString(), Encoding.UTF8, "application/json");
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Gateway server '{_name}' can't be reached: {StreamRedactor.Redact(ex.Message, _redactions)}");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                if ((int)response.StatusCode is 401 or 404)
                {
                    _closed = true;
                }

                throw new UnspokenException((int)response.StatusCode is 401 or 403
                    ? $"Gateway server '{_name}' refused the credentials (HTTP {(int)response.StatusCode}). Check the secret in its headers."
                    : $"Gateway server '{_name}' answered HTTP {(int)response.StatusCode}.");
            }
        }
    }

    private async Task ReadLoopAsync()
    {
        string failure = $"Gateway server '{_name}' closed its event stream.";
        try
        {
            using var request = NewRequest(HttpMethod.Get, _url);
            request.Headers.Accept.ParseAdd("text/event-stream");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, _stop.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                failure = (int)response.StatusCode is 401 or 403
                    ? $"Gateway server '{_name}' refused the credentials (HTTP {(int)response.StatusCode}). Check the secret in its headers."
                    : (int)response.StatusCode is >= 300 and < 400
                        ? $"Gateway server '{_name}' redirected (HTTP {(int)response.StatusCode}); redirects aren't followed. Update the URL."
                        : $"Gateway server '{_name}' answered HTTP {(int)response.StatusCode}.";
                return;
            }

            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(_stop.Token).ConfigureAwait(false));
            var type = "message";
            var data = new StringBuilder();
            while (await reader.ReadLineAsync(_stop.Token).ConfigureAwait(false) is { } line)
            {
                if (line.Length == 0)
                {
                    if (data.Length > 0)
                    {
                        await DispatchAsync(type, data.ToString().TrimEnd('\n')).ConfigureAwait(false);
                    }

                    (type, data) = ("message", data.Clear());
                }
                else if (line.StartsWith("event:", StringComparison.Ordinal))
                {
                    type = line[6..].Trim();
                }
                else if (line.StartsWith("data:", StringComparison.Ordinal))
                {
                    data.Append(line.AsSpan(line.StartsWith("data: ", StringComparison.Ordinal) ? 6 : 5)).Append('\n');
                    if (data.Length > MaxEventChars)
                    {
                        failure = $"Gateway server '{_name}' sent an oversized event.";
                        return;
                    }
                }
            }
        }
        catch (UnspokenException ex)
        {
            failure = ex.Message;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            failure = $"Gateway server '{_name}' can't be reached: {StreamRedactor.Redact(ex.Message, _redactions)}";
        }
        finally
        {
            _closed = true;
            _endpoint.TrySetException(new UnspokenException(failure));
            FailAll(failure);
        }
    }

    private async Task DispatchAsync(string type, string data)
    {
        if (type == "endpoint")
        {
            var endpoint = Uri.TryCreate(_url, data.Trim(), out var u) ? u : null;
            if (endpoint is null || endpoint.Scheme != _url.Scheme || endpoint.Host != _url.Host || endpoint.Port != _url.Port)
            {
                throw new UnspokenException($"Gateway server '{_name}' announced a message endpoint on another origin; refused.");
            }

            _endpoint.TrySetResult(endpoint);
            return;
        }

        JsonObject? message;
        try
        {
            message = JsonNode.Parse(data) as JsonObject;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            return;
        }

        if (message?["method"] is JsonValue mv && mv.TryGetValue<string>(out var method))
        {
            if (message["id"] is { } requestId)
            {
                // Server -> client requests (ping, sampling, roots, elicitation): answer ping, refuse the rest.
                _ = PostAsync(method == "ping"
                    ? new JsonObject { ["jsonrpc"] = "2.0", ["id"] = requestId.DeepClone(), ["result"] = new JsonObject() }
                    : new JsonObject
                    {
                        ["jsonrpc"] = "2.0", ["id"] = requestId.DeepClone(),
                        ["error"] = new JsonObject { ["code"] = -32601, ["message"] = "Not supported by the Unspoken gateway." },
                    }, _stop.Token).ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
            }
        }
        else if (message?["id"] is JsonValue idValue && idValue.TryGetValue<long>(out var id) && _pending.TryRemove(id, out var completion))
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
    }

    private void FailAll(string reason)
    {
        foreach (var id in _pending.Keys)
        {
            if (_pending.TryRemove(id, out var completion))
            {
                completion.TrySetException(new UnspokenException(reason));
            }
        }
    }
}

/// <summary>
/// MCP client for a remote server over Streamable HTTP (MCP 2025-03-26+): one POST per message, the answer as JSON or as
/// an SSE stream. Headers (with secrets filled in) go only to the configured URL: redirects are never followed.
/// </summary>
internal sealed class HttpMcpConnection : IMcpConnection
{
    private const int MaxResponseChars = 16_000_000;
    private readonly string _name;
    private readonly Uri _url;
    private readonly HttpClient _http;
    private readonly IReadOnlyDictionary<string, string> _headers;
    private readonly IReadOnlyList<KeyValuePair<string, string>> _redactions;
    private string? _session;
    private string? _protocol;
    private long _nextId;
    private bool _closed;

    public HttpMcpConnection(string name, Uri url, IReadOnlyDictionary<string, string> headers, IReadOnlyList<KeyValuePair<string, string>> redactions,
        HttpMessageHandler? handler = null)
    {
        _name = name;
        _url = url;
        _headers = headers;
        _redactions = redactions;
        _http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public bool IsAlive => !_closed;

    public async Task<JsonNode?> RequestAsync(string method, JsonNode? parameters, CancellationToken cancellationToken)
    {
        var id = Interlocked.Increment(ref _nextId);
        using var response = await PostAsync(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = method, ["params"] = parameters },
            cancellationToken).ConfigureAwait(false);
        if (method == "initialize" && response.Headers.TryGetValues("Mcp-Session-Id", out var session))
        {
            _session = session.FirstOrDefault();
        }

        JsonObject? answer = null;
        if (response.Content.Headers.ContentType?.MediaType == "text/event-stream")
        {
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false));
            var data = new StringBuilder();
            var total = 0;
            while (answer is null && await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
            {
                total += line.Length;
                if (total > MaxResponseChars)
                {
                    throw new UnspokenException($"Gateway server '{_name}' sent more than {MaxResponseChars / 1_000_000} MB.");
                }

                if (line.StartsWith("data:", StringComparison.Ordinal))
                {
                    data.Append(line.AsSpan(line.StartsWith("data: ", StringComparison.Ordinal) ? 6 : 5)).Append('\n');
                }
                else if (line.Length == 0 && data.Length > 0)
                {
                    answer = await HandleIncomingAsync(data.ToString(), id, cancellationToken).ConfigureAwait(false);
                    data.Clear();
                }
            }

            if (answer is null && data.Length > 0)
            {
                answer = await HandleIncomingAsync(data.ToString(), id, cancellationToken).ConfigureAwait(false);
            }
        }
        else
        {
            var text = await ReadLimitedAsync(response.Content, cancellationToken).ConfigureAwait(false);
            answer = await HandleIncomingAsync(text, id, cancellationToken).ConfigureAwait(false);
        }

        if (answer is null)
        {
            throw new UnspokenException($"Gateway server '{_name}' sent no answer to '{method}'.");
        }

        if (answer["error"] is JsonObject error)
        {
            var code = error["code"] is JsonValue c && c.TryGetValue<int>(out var ci) ? ci : -32603;
            var message = error["message"] is JsonValue m && m.TryGetValue<string>(out var ms) ? ms : "error";
            throw new McpRemoteException(code, StreamRedactor.Redact(message, _redactions));
        }

        var result = answer["result"]?.DeepClone();
        if (method == "initialize" && result?["protocolVersion"] is JsonValue v && v.TryGetValue<string>(out var protocol))
        {
            _protocol = protocol;
        }

        return result;
    }

    public async Task NotifyAsync(string method, JsonNode? parameters)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var _ = await PostAsync(new JsonObject { ["jsonrpc"] = "2.0", ["method"] = method, ["params"] = parameters }, timeout.Token)
            .ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (!_closed && _session is not null)
        {
            // Polite end of session; the server cleans up on its own if this fails.
            try
            {
                using var request = NewRequest(HttpMethod.Delete);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                using var _ = await _http.SendAsync(request, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or UnspokenException)
            {
            }
        }

        _closed = true;
        _http.Dispose();
    }

    private HttpRequestMessage NewRequest(HttpMethod method)
    {
        var request = new HttpRequestMessage(method, _url);
        try
        {
            foreach (var (name, value) in _headers)
            {
                request.Headers.Add(name, value);
            }
        }
        catch (FormatException)
        {
            request.Dispose();
            throw new UnspokenException($"A header for gateway server '{_name}' has an invalid value (check the secret it uses).");
        }

        if (_session is not null)
        {
            request.Headers.Add("Mcp-Session-Id", _session);
        }

        if (_protocol is not null)
        {
            request.Headers.Add("MCP-Protocol-Version", _protocol);
        }

        return request;
    }

    private async Task<HttpResponseMessage> PostAsync(JsonObject message, CancellationToken cancellationToken)
    {
        using var request = NewRequest(HttpMethod.Post);
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        request.Content = new StringContent(message.ToJsonString(), Encoding.UTF8, "application/json");
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Gateway server '{_name}' can't be reached: {StreamRedactor.Redact(ex.Message, _redactions)}");
        }

        var status = (int)response.StatusCode;
        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        response.Dispose();
        if (status == 404 && _session is not null || status == 401)
        {
            _closed = true; // session or token expired: the gateway reconnects (refreshing the token) on the next call
        }

        throw new UnspokenException(status switch
        {
            401 or 403 => $"Gateway server '{_name}' refused the credentials (HTTP {status}). Check the secret in its headers.",
            >= 300 and < 400 => $"Gateway server '{_name}' redirected (HTTP {status}); redirects aren't followed, so credentials stay with the configured URL. Update the URL.",
            _ => $"Gateway server '{_name}' answered HTTP {status}.",
        });
    }

    /// <summary>Picks the answer to <paramref name="id"/> out of one JSON-RPC message or batch; answers the server's own requests.</summary>
    private async Task<JsonObject?> HandleIncomingAsync(string text, long id, CancellationToken cancellationToken)
    {
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(text);
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            return null;
        }

        foreach (var message in node is JsonArray batch ? batch.OfType<JsonObject>() : node is JsonObject single ? [single] : [])
        {
            if (message["method"] is JsonValue mv && mv.TryGetValue<string>(out var method))
            {
                if (message["id"] is { } requestId)
                {
                    // Server -> client requests (ping, sampling, roots, elicitation): answer ping, refuse the rest.
                    using var _ = await PostAsync(method == "ping"
                        ? new JsonObject { ["jsonrpc"] = "2.0", ["id"] = requestId.DeepClone(), ["result"] = new JsonObject() }
                        : new JsonObject
                        {
                            ["jsonrpc"] = "2.0", ["id"] = requestId.DeepClone(),
                            ["error"] = new JsonObject { ["code"] = -32601, ["message"] = "Not supported by the Unspoken gateway." },
                        }, cancellationToken).ConfigureAwait(false);
                }
            }
            else if (message["id"] is JsonValue idValue && idValue.TryGetValue<long>(out var answerId) && answerId == id)
            {
                return message;
            }
        }

        return null;
    }

    private static async Task<string> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        using var reader = new StreamReader(await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false));
        var text = new StringBuilder();
        var chunk = new char[16_384];
        int n;
        while ((n = await reader.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (text.Length + n > MaxResponseChars)
            {
                throw new UnspokenException("A gateway server sent an oversized response.");
            }

            text.Append(chunk, 0, n);
        }

        return text.ToString();
    }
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
            ChildJob.Assign(process); // a gateway server holds tokens: it must not outlive Unspoken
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
