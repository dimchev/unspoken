using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>The client's terminal and environment (Console in production; streams in tests).</summary>
internal sealed class ClientIo
{
    public required Stream Stdin { get; init; }
    public required Stream Stdout { get; init; }
    public required Stream Stderr { get; init; }
    public bool StdinIsTerminal { get; init; }
    public bool StdoutIsTerminal { get; init; }
    public required string CurrentDirectory { get; init; }
    public (int Width, int Height) WindowSize { get; init; } = (120, 30);
    public IReadOnlyDictionary<string, string> Environment { get; init; } = new Dictionary<string, string>();

    private static FileStream RawFd(int fd, FileAccess access) =>
        new(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: false), access, bufferSize: 0);

    /// <summary>User-side actions (windows, clipboard, tools, files). Tests swap it.</summary>
    public IHost Local { get; init; } = new LocalHost();

    public static ClientIo FromConsole()
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in new[] { "UNSPOKEN_AGENT", "TERM", "LANG", "LC_ALL", "COLORTERM" })
        {
            if (System.Environment.GetEnvironmentVariable(name) is { } value)
            {
                env[name] = value;
            }
        }

        // Raw file descriptors, not Console streams: on a terminal .NET's console stdin does its own line editing and
        // ECHOES what is typed, whatever the terminal is set to - including a hidden password.
        var local = new LocalHost();
        return new ClientIo
        {
            Stdin = RawFd(0, FileAccess.Read),
            Stdout = RawFd(1, FileAccess.Write),
            Stderr = RawFd(2, FileAccess.Write),
            StdinIsTerminal = TerminalControl.IsTerminal(0),
            StdoutIsTerminal = TerminalControl.IsTerminal(1),
            CurrentDirectory = System.Environment.CurrentDirectory,
            WindowSize = TerminalControl.Size(),
            Environment = env,
            Local = local,
        };
    }
}

/// <summary>
/// Hardened mode, user side: every command is sent to the Unspoken service, which runs it under its own OS account.
/// This process only relays the terminal and, when the service asks, starts the user's programs (with the secrets the
/// policy allowed), opens windows, talks to the security key, and reads/writes the user's files. It never holds the
/// vault or the session key.
/// </summary>
internal static partial class HardenedClient
{
    /// <summary>Commands that never go to the service (no vault involved, or they manage the service itself).</summary>
    public static bool RunsLocally(string[] args)
    {
        if (args.Length == 0)
        {
            return true;
        }

        var command = args[0].ToLowerInvariant();
        return command is "help" or "--help" or "-h" or "version" or "--version" or "-v" or "guide" or "__clipclear" or "__serve" or "service"
               || (command == "mcp" && args.Length > 1 && args[1].ToLowerInvariant() is "install" or "config" or "clients");
    }

    public static int Run(ServiceSettings settings, string[] args) =>
        RunAsync(settings, args, ClientIo.FromConsole(), protectProcess: true).GetAwaiter().GetResult();

    public static async Task<int> RunAsync(ServiceSettings settings, string[] args, ClientIo io, bool protectProcess)
    {
        if (protectProcess && OperatingSystem.IsLinux())
        {
            // Other processes of this user (an agent) can't ptrace us or read our memory while a password passes through.
            _ = Prctl(PrSetDumpable, 0, 0, 0, 0);
        }

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(settings.Socket)).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            await WriteAsync(io.Stderr, "unspoken: hardened mode is installed, but the Unspoken service isn't running. " +
                                        "Start it with: sudo systemctl start unspoken\n").ConfigureAwait(false);
            return (int)ExitCode.Locked;
        }

        using var stream = new NetworkStream(socket, ownsSocket: false);
        var session = new ClientSession(settings, new FrameChannel(stream, stream), io);
        return session.Run(args);
    }

    private static async Task WriteAsync(Stream stream, string text)
    {
        await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text)).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    private const int PrSetDumpable = 4;

    [LibraryImport("libc", EntryPoint = "prctl")]
    private static partial int Prctl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);
}

internal sealed class ClientSession(ServiceSettings settings, FrameChannel channel, ClientIo io)
{
    private readonly ConcurrentDictionary<uint, IChildProcess> _children = new();
    private readonly Lock _ttyGate = new();

    public int Run(string[] args)
    {
        channel.WriteJson(FrameType.Hello, 0, new JsonObject
        {
            ["v"] = FrameChannel.ProtocolVersion,
            ["argv"] = Json.Array(args),
            ["cwd"] = io.CurrentDirectory,
            ["stdinTty"] = io.StdinIsTerminal,
            ["stdoutTty"] = io.StdoutIsTerminal,
            ["cols"] = io.WindowSize.Width,
            ["rows"] = io.WindowSize.Height,
            ["env"] = Json.Object(io.Environment),
        });

        // Not Console.CancelKeyPress: that initializes .NET's terminal handling, which changes the terminal's modes.
        using var onInterrupt = System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGINT, ctx =>
        {
            ctx.Cancel = true; // our children get SIGINT from the terminal themselves; tell the service
            TrySend(FrameType.Interrupt);
        });
        new Thread(PumpStdin) { IsBackground = true, Name = "unspoken-client-stdin" }.Start();
        try
        {
            while (channel.Read() is { } frame)
            {
                switch (frame.Type)
                {
                    case FrameType.Stdout:
                        try
                        {
                            io.Stdout.Write(frame.Payload);
                            io.Stdout.Flush();
                        }
                        catch (IOException)
                        {
                            return 141; // reader went away (e.g. '| head'): stop like a program killed by SIGPIPE
                        }

                        break;
                    case FrameType.Stderr:
                        try
                        {
                            io.Stderr.Write(frame.Payload);
                            io.Stderr.Flush();
                        }
                        catch (IOException)
                        {
                            // Nowhere to report it.
                        }

                        break;
                    case FrameType.TermMode:
                        SetTerminalMode(Json.Str(frame.Json(), "mode"));
                        break;
                    case FrameType.Op:
                        var op = frame.Json();
                        var id = frame.Id;
                        _ = Task.Run(() => Answer(id, op));
                        break;
                    case FrameType.ChildIn when _children.TryGetValue(frame.Id, out var child):
                        try
                        {
                            child.Input?.Write(frame.Payload);
                            child.Input?.Flush();
                        }
                        catch (IOException)
                        {
                            // The child closed its stdin.
                        }

                        break;
                    case FrameType.ChildInEof when _children.TryGetValue(frame.Id, out var child):
                        try
                        {
                            child.Input?.Close();
                        }
                        catch (IOException)
                        {
                            // Already closed.
                        }

                        break;
                    case FrameType.Exit:
                        return Json.Int(frame.Json(), "code", 1);
                }
            }

            io.Stderr.Write("unspoken: lost the connection to the Unspoken service.\n"u8);
            return 1;
        }
        finally
        {
            RestoreTerminal();
            foreach (var child in _children.Values)
            {
                child.Kill();
            }
        }
    }

    private void PumpStdin()
    {
        var buffer = new byte[4096];
        try
        {
            int n;
            while ((n = io.Stdin.Read(buffer, 0, buffer.Length)) > 0)
            {
                channel.Write(FrameType.Stdin, 0, buffer.AsSpan(0, n));
            }

            channel.Write(FrameType.StdinEof);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // Connection or stdin closed.
        }
    }

    private void TrySend(FrameType type)
    {
        try
        {
            channel.Write(type);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // Connection gone.
        }
    }

    private void Answer(uint id, JsonObject op)
    {
        JsonObject result;
        try
        {
            result = Do(op);
            result["ok"] = true;
        }
        catch (UnspokenException ex)
        {
            result = new JsonObject { ["ok"] = false, ["error"] = ex.Message, ["code"] = (int)ex.Code };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception
                                       or InvalidOperationException)
        {
            result = new JsonObject { ["ok"] = false, ["error"] = ex.Message, ["code"] = (int)ExitCode.Error };
        }

        if (Json.Str(op, "kind") != "kill")
        {
            try
            {
                channel.WriteJson(FrameType.OpResult, id, result);
            }
            catch (IOException)
            {
                // Connection gone.
            }
        }
    }

    /// <summary>User-side actions the service asked for. Each runs as the user, the way portable mode would.</summary>
    private JsonObject Do(JsonObject op)
    {
        var local = io.Local;
        switch (Json.Str(op, "kind"))
        {
            case "spawn":
                return Spawn(op);
            case "kill":
                if (_children.TryGetValue((uint)Json.Int(op, "child"), out var victim))
                {
                    victim.Kill();
                }

                return [];
            case "window":
                // The new window runs the root-installed client (not whatever 'unspoken' is first on this user's PATH).
                var args = Json.Strings(op, "args");
                var opened = local is LocalHost && File.Exists(settings.ClientPath)
                    ? PrivateWindow.TryOpen(args, settings.ClientPath)
                    : local.OpenWindow(args);
                return new JsonObject { ["opened"] = opened };
            case "clipboard":
                local.CopyToClipboard(Json.Str(op, "value") ?? "", Json.Int(op, "seconds", 20));
                return [];
            case "browser":
                var url = Json.Str(op, "url") ?? "";
                if (!url.StartsWith("https://", StringComparison.Ordinal) && !url.StartsWith("http://127.0.0.1", StringComparison.Ordinal)
                    && !url.StartsWith("http://localhost", StringComparison.Ordinal))
                {
                    throw new UnspokenException("Refusing to open a non-https URL.");
                }

                local.OpenBrowser(url);
                return [];
            case "sudoRules": // fixed command, no arguments from the service
                return new JsonObject { ["stdout"] = local.ListSudoRules() };
            case "hasTool":
                return new JsonObject { ["result"] = IsFido2Tool(op) && local.HasTool(Json.Str(op, "tool")!) };
            case "runTool":
                if (!IsFido2Tool(op))
                {
                    throw new UnspokenException("The service may only run the security-key tools here.");
                }

                try
                {
                    return new JsonObject { ["stdout"] = local.RunTool(Json.Str(op, "tool")!, Json.Strings(op, "args"), Json.Str(op, "stdin") ?? "") };
                }
                finally
                {
                    ReapplyTerminalMode();
                }
            case "fileExists":
                return new JsonObject { ["result"] = local.UserFileExists(UserPath(op)) };
            case "readFile":
                return new JsonObject { ["content"] = local.ReadUserFile(UserPath(op)) };
            case "writeFile":
                local.WriteUserFile(UserPath(op), Json.Str(op, "content") ?? "");
                return [];
            default:
                throw new UnspokenException("This client doesn't understand the service's request; update the client.");
        }
    }

    private static bool IsFido2Tool(JsonObject op) => Json.Str(op, "tool") is "fido2-token" or "fido2-cred" or "fido2-assert";

    /// <summary>Relative paths are relative to where the user ran the command.</summary>
    private string UserPath(JsonObject op) =>
        Path.GetFullPath(Json.Str(op, "path") ?? throw new UnspokenException("No path."), io.CurrentDirectory);

    private JsonObject Spawn(JsonObject op)
    {
        var id = (uint)Json.Int(op, "child");
        var spec = new ChildSpec(Json.Str(op, "file") ?? "", Json.Strings(op, "args"), Json.Map(op, "env"))
        {
            WorkingDirectory = Json.Str(op, "cwd") ?? io.CurrentDirectory,
            Stdin = Json.Str(op, "stdin") == "closed" ? ChildStdin.Closed : ChildStdin.Pipe,
            RedirectStderr = Json.Str(op, "stderr") != "inherit",
        };
        var child = LocalChildProcess.Start(spec);
        if (child.Process is { } process)
        {
            ChildJob.Assign(process);
        }

        _children[id] = child;
        ReapplyTerminalMode();
        var outPump = Task.Run(() => Pump(child.Output, FrameType.ChildOut, id));
        var errPump = child.Error is { } error ? Task.Run(() => Pump(error, FrameType.ChildErr, id)) : Task.CompletedTask;
        _ = Task.Run(async () =>
        {
            await child.WaitForExitAsync().ConfigureAwait(false);
            ReapplyTerminalMode();
            await Task.WhenAll(outPump, errPump).ConfigureAwait(false); // all output before the exit frame
            _children.TryRemove(id, out _);
            try
            {
                channel.WriteJson(FrameType.ChildExit, id, new JsonObject { ["code"] = child.ExitCode });
            }
            catch (IOException)
            {
                // Connection gone.
            }

            child.Dispose();
        });
        return new JsonObject { ["pid"] = child.Id };
    }

    private void Pump(Stream source, FrameType type, uint id)
    {
        var buffer = new byte[8192];
        try
        {
            int n;
            while ((n = source.Read(buffer, 0, buffer.Length)) > 0)
            {
                channel.Write(type, id, buffer.AsSpan(0, n));
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // Child or connection gone.
        }
    }

    // ---- terminal modes ------------------------------------------------------------------------

    private string? _mode;

    /// <summary>
    /// Sets the user's terminal with tcsetattr directly. (Not via stty: .NET resets terminal settings around child
    /// processes, which undid stty's changes and let a typed password echo.)
    /// </summary>
    private void SetTerminalMode(string? mode)
    {
        if (!io.StdinIsTerminal || io.Local is not LocalHost)
        {
            return;
        }

        lock (_ttyGate)
        {
            _mode = mode;
            TerminalControl.Apply(mode);
        }
    }

    /// <summary>Starting or ending a child can reset the terminal (.NET restores it for children): set our mode again.</summary>
    private void ReapplyTerminalMode()
    {
        if (!io.StdinIsTerminal || io.Local is not LocalHost)
        {
            return;
        }

        lock (_ttyGate)
        {
            if (_mode is not null)
            {
                TerminalControl.Apply(_mode);
            }
        }
    }

    private void RestoreTerminal()
    {
        lock (_ttyGate)
        {
            TerminalControl.Restore();
        }
    }
}

/// <summary>termios on stdin via libc (Linux glibc layout: four 32-bit flag words, c_line, c_cc[32], two speeds).</summary>
internal static unsafe partial class TerminalControl
{
    private const int TermiosSize = 64;
    private const int LFlag = 12;
    private const int Cc = 17;
    private const int VTime = 5;
    private const int VMin = 6;
    private const uint Echo = 0x8;
    private const uint Icanon = 0x2;
    private static byte[]? _original;

    public static void Apply(string? mode)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var current = new byte[TermiosSize];
        fixed (byte* p = current)
        {
            if (Tcgetattr(0, p) != 0)
            {
                return;
            }
        }

        _original ??= current;
        var next = (byte[])_original.Clone();
        // Set line editing and echo explicitly: .NET may have changed the terminal before we saved it.
        var lflag = BitConverter.ToUInt32(next, LFlag) | Icanon | Echo;
        switch (mode)
        {
            case "hidden":
                lflag &= ~Echo;
                break;
            case "key":
                lflag &= ~(Echo | Icanon);
                next[Cc + VMin] = 1;
                next[Cc + VTime] = 0;
                break;
            case "raw":
                fixed (byte* p = next)
                {
                    Cfmakeraw(p);
                }

                lflag = BitConverter.ToUInt32(next, LFlag);
                break;
        }

        BitConverter.TryWriteBytes(next.AsSpan(LFlag), lflag);
        fixed (byte* p = next)
        {
            _ = Tcsetattr(0, 0, p);
        }
    }

    public static void Restore()
    {
        if (_original is { } original && OperatingSystem.IsLinux())
        {
            fixed (byte* p = original)
            {
                _ = Tcsetattr(0, 0, p);
            }
        }
    }

    public static bool IsTerminal(int fd) => OperatingSystem.IsLinux() ? Isatty(fd) == 1 : fd == 0 ? !Console.IsInputRedirected : !Console.IsOutputRedirected;

    /// <summary>Columns and rows of the terminal on stdout (TIOCGWINSZ), without touching .NET's Console.</summary>
    public static (int Width, int Height) Size()
    {
        if (OperatingSystem.IsLinux())
        {
            var size = stackalloc ushort[4];
            if (Ioctl(1, 0x5413, size) == 0 && size[1] > 0 && size[0] > 0)
            {
                return (size[1], size[0]);
            }
        }

        return (120, 30);
    }

    [LibraryImport("libc", EntryPoint = "isatty")]
    private static partial int Isatty(int fd);

    [LibraryImport("libc", EntryPoint = "ioctl")]
    private static partial int Ioctl(int fd, nuint request, ushort* size);

    [LibraryImport("libc", EntryPoint = "tcgetattr")]
    private static partial int Tcgetattr(int fd, byte* termios);

    [LibraryImport("libc", EntryPoint = "tcsetattr")]
    private static partial int Tcsetattr(int fd, int optionalActions, byte* termios);

    [LibraryImport("libc", EntryPoint = "cfmakeraw")]
    private static partial void Cfmakeraw(byte* termios);
}
