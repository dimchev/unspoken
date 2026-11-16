using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Unspoken.Core;

/// <summary>
/// A per-run HTTPS proxy on 127.0.0.1 for children that got secrets: it only opens tunnels (CONNECT) to the hosts those
/// secrets are bound to (<c>allow-host</c>), so a child that honours HTTPS_PROXY can't send them anywhere else. It sees
/// only encrypted TLS, never the secrets. Plain-HTTP requests are refused. Programs that ignore proxy settings aren't
/// stopped by this; <c>--sandbox offline</c> is the strong option.
/// </summary>
public sealed class EgressProxy : IAsyncDisposable
{
    private const int MaxHeader = 8192;
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

    private readonly TcpListener _listener;
    private readonly IReadOnlyList<string> _allowed;
    private readonly Func<string, int, CancellationToken, Task<Stream>> _connect;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<string> _refused = [];
    private readonly Task _accept;

    private EgressProxy(IReadOnlyList<string> allowed, Func<string, int, CancellationToken, Task<Stream>>? connect)
    {
        _allowed = allowed;
        _connect = connect ?? ConnectAsync;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        _accept = Task.Run(AcceptLoopAsync);
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public string Url => $"http://127.0.0.1:{Port}";

    /// <summary>Destinations ("host:port") that were refused, for telling the user how to allow them.</summary>
    public IReadOnlyList<string> Refused
    {
        get
        {
            lock (_refused)
            {
                return [.. _refused.Distinct(StringComparer.OrdinalIgnoreCase)];
            }
        }
    }

    /// <param name="allowed">Host patterns (as for allow-host); empty = refuse everything.</param>
    /// <param name="connect">Opens the upstream connection (replaceable in tests).</param>
    public static EgressProxy Start(IEnumerable<string> allowed, Func<string, int, CancellationToken, Task<Stream>>? connect = null) =>
        new([.. allowed.Distinct(StringComparer.OrdinalIgnoreCase)], connect);

    /// <summary>Environment that points common tools (curl, git, Python, Go, .NET, Node 24+) at the proxy. Loopback stays direct.</summary>
    public IReadOnlyDictionary<string, string> Environment()
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" })
        {
            env[name] = Url;
            if (!OperatingSystem.IsWindows())
            {
                env[name.ToLowerInvariant()] = Url;
            }
        }

        env["NO_PROXY"] = "localhost,127.0.0.1,::1";
        if (!OperatingSystem.IsWindows())
        {
            env["no_proxy"] = env["NO_PROXY"];
        }

        env["NODE_USE_ENV_PROXY"] = "1";
        return env;
    }

    public bool IsAllowed(string host, int port) =>
        Uri.TryCreate($"https://{(host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host)}:{port}/", UriKind.Absolute, out var uri) &&
        _allowed.Any(p => HostPattern.Matches(p, uri));

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        try
        {
            await _accept.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }

        _stop.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }

            _ = Task.Run(() => ServeAsync(client));
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        var stream = client.GetStream();
        try
        {
            var head = await ReadHeadAsync(stream, _stop.Token).ConfigureAwait(false);
            var requestLine = head?.Split("\r\n", 2)[0].Split(' ');
            if (requestLine is not [var method, var target, _])
            {
                await RespondAsync(stream, 400, "unspoken: malformed proxy request.").ConfigureAwait(false);
                return;
            }

            if (!method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
            {
                await RespondAsync(stream, 403, "unspoken: only HTTPS is allowed for commands that hold secrets.").ConfigureAwait(false);
                return;
            }

            var colon = target.LastIndexOf(':');
            if (colon <= 0 || !int.TryParse(target[(colon + 1)..], out var port) || port is <= 0 or > 65535)
            {
                await RespondAsync(stream, 400, "unspoken: CONNECT needs host:port.").ConfigureAwait(false);
                return;
            }

            var host = target[..colon].Trim('[', ']');
            if (!IsAllowed(host, port))
            {
                lock (_refused)
                {
                    _refused.Add($"{host}:{port}");
                }

                await RespondAsync(stream, 403,
                    $"unspoken: {host} is not an allowed destination for the secrets this command holds. " +
                    $"A human can allow it with: unspoken allow-host <secret> {host}").ConfigureAwait(false);
                return;
            }

            Stream upstream;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                timeout.CancelAfter(ConnectTimeout);
                upstream = await _connect(host, port, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or IOException)
            {
                await RespondAsync(stream, 502, $"unspoken: can't reach {host}:{port}.").ConfigureAwait(false);
                return;
            }

            await using (upstream.ConfigureAwait(false))
            {
                await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), _stop.Token).ConfigureAwait(false);
                using var done = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                var up = PipeAsync(stream, upstream, done.Token);
                var down = PipeAsync(upstream, stream, done.Token);
                await Task.WhenAny(up, down).ConfigureAwait(false);
                await done.CancelAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Client or server went away.
        }
    }

    private static async Task<Stream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        var tcp = new TcpClient();
        try
        {
            await tcp.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            return new OwningStream(tcp);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task<string?> ReadHeadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[MaxHeader];
        var length = 0;
        while (length < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(length, 1), cancellationToken).ConfigureAwait(false); // byte-wise: don't eat tunnel data
            if (n == 0)
            {
                return null;
            }

            length += n;
            if (length >= 4 && buffer.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8))
            {
                return Encoding.Latin1.GetString(buffer, 0, length);
            }
        }

        return null;
    }

    private static Task RespondAsync(Stream stream, int status, string message)
    {
        var reason = status switch { 400 => "Bad Request", 403 => "Forbidden", _ => "Bad Gateway" };
        var body = Encoding.UTF8.GetBytes(message + "\n");
        var head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
        byte[] response = [.. head, .. body];
        return stream.WriteAsync(response).AsTask();
    }

    private static async Task PipeAsync(Stream from, Stream to, CancellationToken cancellationToken)
    {
        try
        {
            await from.CopyToAsync(to, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }
    }

    /// <summary>A NetworkStream that also disposes its TcpClient.</summary>
    private sealed class OwningStream(TcpClient client) : Stream
    {
        private readonly NetworkStream _inner = client.GetStream();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _inner.ReadAsync(buffer, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => _inner.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
                client.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
