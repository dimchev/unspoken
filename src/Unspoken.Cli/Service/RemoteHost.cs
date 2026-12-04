using System.Collections.Concurrent;
using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>Bytes from the client's stdin, readable byte by byte (no read-ahead, so keys, lines and pipes can share it).</summary>
internal sealed class InputBuffer
{
    private readonly Queue<byte> _bytes = new();
    private readonly object _gate = new(); // Monitor.Wait/Pulse needs a plain object
    private bool _eof;

    public void Add(ReadOnlySpan<byte> data)
    {
        lock (_gate)
        {
            foreach (var b in data)
            {
                _bytes.Enqueue(b);
            }

            Monitor.PulseAll(_gate);
        }
    }

    public void Complete()
    {
        lock (_gate)
        {
            _eof = true;
            Monitor.PulseAll(_gate);
        }
    }

    public bool Available
    {
        get
        {
            lock (_gate)
            {
                return _bytes.Count > 0;
            }
        }
    }

    /// <summary>A byte, -1 at end of input, -2 on timeout or cancellation.</summary>
    public int ReadByte(int timeoutMs = Timeout.Infinite, CancellationToken cancellationToken = default)
    {
        using var registration = cancellationToken.Register(() =>
        {
            lock (_gate)
            {
                Monitor.PulseAll(_gate);
            }
        });
        var deadline = timeoutMs == Timeout.Infinite ? DateTime.MaxValue : DateTime.UtcNow.AddMilliseconds(timeoutMs);
        lock (_gate)
        {
            while (_bytes.Count == 0)
            {
                if (_eof)
                {
                    return -1;
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    return -2;
                }

                var wait = deadline == DateTime.MaxValue ? 250 : (int)Math.Min(250, (deadline - DateTime.UtcNow).TotalMilliseconds);
                if (wait <= 0)
                {
                    return -2;
                }

                Monitor.Wait(_gate, wait);
            }

            return _bytes.Dequeue();
        }
    }

    /// <summary>Blocks until at least one byte (returns the count) or end of input (0) or cancellation (-1).</summary>
    public int Read(Span<byte> buffer, CancellationToken cancellationToken = default)
    {
        var first = ReadByte(Timeout.Infinite, cancellationToken);
        if (first < 0)
        {
            return first == -1 ? 0 : -1;
        }

        buffer[0] = (byte)first;
        var count = 1;
        lock (_gate)
        {
            while (count < buffer.Length && _bytes.Count > 0)
            {
                buffer[count++] = _bytes.Dequeue();
            }
        }

        return count;
    }
}

/// <summary>The client's stdin as a stream.</summary>
internal sealed class InputStream(InputBuffer input) : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Math.Max(0, input.Read(buffer.AsSpan(offset, count)));

    public override int Read(Span<byte> buffer) => Math.Max(0, input.Read(buffer));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.Run(() => Math.Max(0, input.Read(buffer.AsSpan(offset, count), cancellationToken)), cancellationToken);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        new(Task.Run(() => Math.Max(0, input.Read(buffer.Span, cancellationToken)), cancellationToken));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>Writes become frames of one type (stdout, stderr, or a child's stdin).</summary>
internal sealed class FrameOutStream(FrameChannel channel, FrameType type, uint id = 0, FrameType? closeFrame = null) : Stream
{
    private int _closed;

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length > 0)
        {
            channel.Write(type, id, buffer);
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Write(buffer.AsSpan(offset, count));
        return Task.CompletedTask;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override void Flush()
    {
    }

    protected override void Dispose(bool disposing)
    {
        if (closeFrame is { } close && Interlocked.Exchange(ref _closed, 1) == 0)
        {
            try
            {
                channel.Write(close, id);
            }
            catch (IOException)
            {
                // Connection gone.
            }
        }

        base.Dispose(disposing);
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>Text from the client's stdin, decoded one character at a time (Console.In in the worker).</summary>
internal sealed class InputTextReader(InputBuffer input) : TextReader
{
    private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();
    private int _peeked = -1;

    public override int Peek() => _peeked >= 0 ? _peeked : _peeked = ReadChar();

    public override int Read()
    {
        if (_peeked >= 0)
        {
            var c = _peeked;
            _peeked = -1;
            return c;
        }

        return ReadChar();
    }

    private int ReadChar()
    {
        Span<byte> one = stackalloc byte[1];
        Span<char> chars = stackalloc char[2];
        while (true)
        {
            var b = input.ReadByte();
            if (b < 0)
            {
                return -1;
            }

            one[0] = (byte)b;
            var n = _decoder.GetChars(one, chars, flush: false);
            if (n > 0)
            {
                return chars[0];
            }
        }
    }
}

/// <summary>
/// The worker's side of hardened mode: terminal I/O, windows, clipboard, security-key tools, files and child processes
/// are requested from the user's client, which does them as the user.
/// </summary>
internal sealed class RemoteHost : IHost
{
    private readonly FrameChannel _channel;
    private readonly InputBuffer _input = new();
    private readonly ConcurrentDictionary<uint, TaskCompletionSource<JsonObject>> _ops = new();
    private readonly ConcurrentDictionary<uint, RemoteChild> _children = new();
    private uint _nextId;
    private TerminalMode _mode = TerminalMode.Line;

    public RemoteHost(FrameChannel channel, JsonObject hello, int callerPid)
    {
        _channel = channel;
        StdinIsTerminal = Json.Bool(hello, "stdinTty");
        StdoutIsTerminal = Json.Bool(hello, "stdoutTty");
        CurrentDirectory = Json.Str(hello, "cwd") is { Length: > 0 } cwd && Path.IsPathRooted(cwd) ? cwd : "/";
        WindowSize = (Math.Clamp(Json.Int(hello, "cols", 120), 20, 1000), Math.Clamp(Json.Int(hello, "rows", 30), 5, 1000));
        CallerProcessId = callerPid;
    }

    public InputBuffer Input => _input;

    public bool IsRemote => true;

    public bool StdinIsTerminal { get; }

    public bool StdoutIsTerminal { get; }

    public string CurrentDirectory { get; }

    public int CallerProcessId { get; }

    public (int Width, int Height) WindowSize { get; }

    public bool HasRunningChildren => _children.Values.Any(c => !c.HasExited);

    // ---- frames from the client ----------------------------------------------------------------

    public void Dispatch(Frame frame)
    {
        switch (frame.Type)
        {
            case FrameType.Stdin:
                _input.Add(frame.Payload);
                break;
            case FrameType.StdinEof:
                _input.Complete();
                break;
            case FrameType.OpResult when _ops.TryRemove(frame.Id, out var op):
                op.TrySetResult(frame.Json());
                break;
            case FrameType.ChildOut when _children.TryGetValue(frame.Id, out var child):
                child.OutputPipe.Add(frame.Payload);
                break;
            case FrameType.ChildErr when _children.TryGetValue(frame.Id, out var child):
                child.ErrorPipe.Add(frame.Payload);
                break;
            case FrameType.ChildExit when _children.TryGetValue(frame.Id, out var child):
                child.Exited(Json.Int(frame.Json(), "code", -1));
                break;
        }
    }

    /// <summary>The client disconnected: fail everything that waits on it.</summary>
    public void Disconnected()
    {
        _input.Complete();
        foreach (var op in _ops.Values)
        {
            op.TrySetException(new UnspokenException("The client disconnected."));
        }

        foreach (var child in _children.Values)
        {
            child.Exited(-1);
        }
    }

    public JsonObject Call(JsonObject request)
    {
        var id = Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ops[id] = completion;
        _channel.WriteJson(FrameType.Op, id, request);
        var result = completion.Task.GetAwaiter().GetResult();
        return Json.Bool(result, "ok")
            ? result
            : throw new UnspokenException(Json.Str(result, "error") ?? "The client couldn't do that.",
                (ExitCode)Json.Int(result, "code", (int)ExitCode.Error));
    }

    // ---- terminal ------------------------------------------------------------------------------

    public Stream OpenStdin() => new InputStream(_input);

    public Stream OpenStdout() => new FrameOutStream(_channel, FrameType.Stdout);

    public void SetMode(TerminalMode mode)
    {
        if (mode != _mode && StdinIsTerminal)
        {
            _mode = mode;
            _channel.WriteJson(FrameType.TermMode, 0, new JsonObject { ["mode"] = mode.ToString().ToLowerInvariant() });
        }
    }

    public bool KeyAvailable
    {
        get
        {
            SetMode(TerminalMode.Key);
            return _input.Available;
        }
    }

    public ConsoleKeyInfo ReadKey()
    {
        SetMode(TerminalMode.Key);
        var b = _input.ReadByte();
        if (b == -1)
        {
            throw new UnspokenException("Input ended.", ExitCode.Usage);
        }

        return DecodeKey(b, _input);
    }

    internal static ConsoleKeyInfo DecodeKey(int b, InputBuffer input)
    {
        switch (b)
        {
            case '\r' or '\n':
                return new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false);
            case 0x7f or 0x08:
                return new ConsoleKeyInfo('\b', ConsoleKey.Backspace, false, false, false);
            case '\t':
                return new ConsoleKeyInfo('\t', ConsoleKey.Tab, false, false, false);
            case 0x1b:
                // A lone ESC is Escape; ESC [ ... / ESC O x are arrow or function keys (ignored by every prompt).
                var next = input.ReadByte(30);
                if (next < 0)
                {
                    return new ConsoleKeyInfo('\u001b', ConsoleKey.Escape, false, false, false);
                }

                if (next is '[' or 'O')
                {
                    int c;
                    do
                    {
                        c = input.ReadByte(30);
                    }
                    while (c >= 0 && !(c is >= 0x40 and <= 0x7e));
                }

                return new ConsoleKeyInfo('\0', 0, false, false, false);
            case < 0x20:
                var letter = (char)('A' + b - 1);
                return new ConsoleKeyInfo((char)b, (ConsoleKey)letter, false, false, true);
        }

        // UTF-8: gather continuation bytes.
        var bytes = new List<byte> { (byte)b };
        var expected = b >= 0xF0 ? 4 : b >= 0xE0 ? 3 : b >= 0xC0 ? 2 : 1;
        while (bytes.Count < expected && input.ReadByte(100) is var more and >= 0)
        {
            bytes.Add((byte)more);
        }

        var ch = Encoding.UTF8.GetString(bytes.ToArray()).FirstOrDefault('\0');
        var key = char.IsAsciiLetter(ch) ? (ConsoleKey)char.ToUpperInvariant(ch)
            : char.IsAsciiDigit(ch) ? ConsoleKey.D0 + (ch - '0')
            : ch == ' ' ? ConsoleKey.Spacebar
            : 0;
        return new ConsoleKeyInfo(ch, key, char.IsAsciiLetterUpper(ch), false, false);
    }

    public string? ReadLine()
    {
        SetMode(TerminalMode.Line);
        return ReadLineRaw();
    }

    public char[]? ReadHiddenLine(int maxLength)
    {
        SetMode(TerminalMode.Hidden);
        try
        {
            var line = ReadLineRaw() ?? throw new UnspokenException("Input ended.", ExitCode.Usage);
            return line.Length <= maxLength ? line.ToCharArray() : throw new UnspokenException("Input too long.", ExitCode.Usage);
        }
        finally
        {
            SetMode(TerminalMode.Line);
        }
    }

    private string? ReadLineRaw()
    {
        var bytes = new List<byte>();
        while (true)
        {
            var b = _input.ReadByte();
            if (b == -1)
            {
                return bytes.Count == 0 ? null : Encoding.UTF8.GetString(bytes.ToArray());
            }

            if (b == '\n')
            {
                break;
            }

            if (b is 0x7f or 0x08)
            {
                // Backspace that reached us (terminal without line editing): drop the last character.
                while (bytes.Count > 0 && (bytes[^1] & 0xC0) == 0x80)
                {
                    bytes.RemoveAt(bytes.Count - 1);
                }

                if (bytes.Count > 0)
                {
                    bytes.RemoveAt(bytes.Count - 1);
                }
            }
            else if (b != '\r')
            {
                bytes.Add((byte)b);
            }
        }

        var text = Encoding.UTF8.GetString(bytes.ToArray());
        bytes.Clear();
        return text;
    }

    public void SetTitle(string title)
    {
        if (StdoutIsTerminal)
        {
            Console.Out.Write($"\u001b]0;{new string(title.Where(c => !char.IsControl(c)).ToArray())}\u0007");
        }
    }

    public void Clear() => Console.Out.Write("\u001b[2J\u001b[H");

    // ---- things done by the client, as the user --------------------------------------------------

    public bool OpenWindow(string[] unspokenArgs) =>
        Json.Bool(Call(new JsonObject { ["kind"] = "window", ["args"] = Json.Array(unspokenArgs) }), "opened");

    public void CopyToClipboard(string value, int seconds) =>
        Call(new JsonObject { ["kind"] = "clipboard", ["value"] = value, ["seconds"] = seconds });

    public void OpenBrowser(string url) => Call(new JsonObject { ["kind"] = "browser", ["url"] = url });

    public string? ListSudoRules() => Json.Str(Call(new JsonObject { ["kind"] = "sudoRules" }), "stdout");

    public bool HasTool(string tool) => Json.Bool(Call(new JsonObject { ["kind"] = "hasTool", ["tool"] = tool }), "result");

    public string RunTool(string tool, string[] args, string stdin) =>
        Json.Str(Call(new JsonObject { ["kind"] = "runTool", ["tool"] = tool, ["args"] = Json.Array(args), ["stdin"] = stdin }), "stdout") ?? "";

    public bool UserFileExists(string path) =>
        Json.Bool(Call(new JsonObject { ["kind"] = "fileExists", ["path"] = path }), "result");

    public string ReadUserFile(string path) =>
        Json.Str(Call(new JsonObject { ["kind"] = "readFile", ["path"] = path }), "content") ?? "";

    public void WriteUserFile(string path, string content) =>
        Call(new JsonObject { ["kind"] = "writeFile", ["path"] = path, ["content"] = content });

    // ---- child processes -----------------------------------------------------------------------

    /// <summary>The client starts the program as the user; its output comes back here for redaction.</summary>
    public IChildProcess StartChild(ChildSpec spec)
    {
        var id = Interlocked.Increment(ref _nextId);
        var child = new RemoteChild(this, _channel, id, spec);
        _children[id] = child;
        try
        {
            var result = Call(new JsonObject
            {
                ["kind"] = "spawn",
                ["child"] = id,
                ["file"] = spec.File,
                ["args"] = Json.Array(spec.Arguments),
                ["env"] = Json.Object(spec.Environment),
                ["cwd"] = spec.WorkingDirectory ?? CurrentDirectory,
                ["stdin"] = spec.Stdin == ChildStdin.Closed ? "closed" : "pipe",
                ["stderr"] = spec.RedirectStderr ? "pipe" : "inherit",
            });
            child.Started(Json.Int(result, "pid"));
        }
        catch
        {
            _children.TryRemove(id, out _);
            throw;
        }

        if (spec.Stdin == ChildStdin.Inherit)
        {
            child.ForwardInput(_input);
        }

        return child;
    }

    internal void Kill(uint child)
    {
        try
        {
            _channel.WriteJson(FrameType.Op, Interlocked.Increment(ref _nextId), new JsonObject { ["kind"] = "kill", ["child"] = child });
        }
        catch (IOException)
        {
            // Connection gone: the client kills its children itself.
        }
    }

    internal void Forget(uint child) => _children.TryRemove(child, out _);
}

/// <summary>A program the client started for us.</summary>
internal sealed class RemoteChild : IChildProcess
{
    private readonly RemoteHost _host;
    private readonly uint _id;
    private readonly TaskCompletionSource<int> _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _stopForwarding = new();

    public RemoteChild(RemoteHost host, FrameChannel channel, uint id, ChildSpec spec)
    {
        _host = host;
        _id = id;
        Input = spec.Stdin == ChildStdin.Pipe ? new FrameOutStream(channel, FrameType.ChildIn, id, FrameType.ChildInEof) : null;
        InputSink = spec.Stdin == ChildStdin.Inherit ? new FrameOutStream(channel, FrameType.ChildIn, id, FrameType.ChildInEof) : null;
        Output = new InputStream(OutputPipe);
        Error = spec.RedirectStderr ? new InputStream(ErrorPipe) : null;
    }

    public InputBuffer OutputPipe { get; } = new();

    public InputBuffer ErrorPipe { get; } = new();

    private Stream? InputSink { get; }

    public int Id { get; private set; }

    public Stream? Input { get; }

    public Stream Output { get; }

    public Stream? Error { get; }

    public bool HasExited => _exit.Task.IsCompleted;

    public int ExitCode => _exit.Task.IsCompleted ? _exit.Task.Result : throw new InvalidOperationException("Still running.");

    public System.Diagnostics.Process? Process => null;

    internal void Started(int pid) => Id = pid;

    internal void Exited(int code)
    {
        // Output frames arrive before the exit frame (one ordered connection): end the streams, then report.
        OutputPipe.Complete();
        ErrorPipe.Complete();
        _stopForwarding.Cancel();
        _exit.TrySetResult(code);
        _host.Forget(_id);
    }

    /// <summary>run without --tty: the user's input (terminal or pipe) goes to the child, as if it inherited stdin.</summary>
    internal void ForwardInput(InputBuffer input) =>
        new Thread(() =>
        {
            var buffer = new byte[4096];
            try
            {
                while (true)
                {
                    var n = input.Read(buffer, _stopForwarding.Token);
                    if (n <= 0)
                    {
                        if (n == 0)
                        {
                            InputSink!.Dispose(); // end of the user's input: EOF for the child
                        }

                        return;
                    }

                    InputSink!.Write(buffer, 0, n);
                }
            }
            catch (IOException)
            {
                // Connection gone.
            }
        }) { IsBackground = true, Name = "unspoken-child-stdin" }.Start();

    public Task WaitForExitAsync(CancellationToken cancellationToken = default) => _exit.Task.WaitAsync(cancellationToken);

    public bool WaitForExit(TimeSpan timeout) => _exit.Task.Wait(timeout);

    public void Kill()
    {
        if (!HasExited)
        {
            _host.Kill(_id);
        }
    }

    public void Dispose()
    {
        Input?.Dispose();
        _stopForwarding.Cancel();
    }
}
