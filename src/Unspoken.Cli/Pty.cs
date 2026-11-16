using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Windows: every child Unspoken starts joins one job object that is killed when Unspoken exits, so a crashed or killed
/// Unspoken (e.g. the MCP server) can't leave children running with secrets in their environment.
/// </summary>
internal static partial class ChildJob
{
    private static readonly Lazy<nint> Job = new(CreateKillOnCloseJob);

    public static void Assign(Process process)
    {
        if (!OperatingSystem.IsWindows() || Job.Value == 0)
        {
            return;
        }

        try
        {
            AssignProcessToJobObject(Job.Value, process.Handle);
        }
        catch (InvalidOperationException)
        {
            // Already exited.
        }
    }

    /// <summary>A job of its own (killed as a unit on timeout), also tied to Unspoken's lifetime.</summary>
    internal static nint CreateKillOnCloseJob()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        var job = CreateJobObjectW(0, 0);
        if (job == 0)
        {
            return 0;
        }

        var info = new ExtendedLimitInformation { BasicLimitInformation = { LimitFlags = 0x2000 } }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        unsafe
        {
            SetInformationJobObject(job, 9, &info, (uint)sizeof(ExtendedLimitInformation)); // JobObjectExtendedLimitInformation
        }

        return job;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ExtendedLimitInformation
    {
        public BasicLimitInformation BasicLimitInformation;
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [LibraryImport("kernel32.dll")]
    internal static partial nint CreateJobObjectW(nint attributes, nint name);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool SetInformationJobObject(nint job, int infoClass, void* info, uint length);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AssignProcessToJobObject(nint job, nint process);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool TerminateJobObject(nint job, uint exitCode);
}

/// <summary>
/// 'run --tty': the child gets a real terminal (ConPTY on Windows, script(1) on Linux/macOS) so interactive programs
/// (psql, ssh, REPLs) work, while everything it prints still passes through the redactor.
/// </summary>
internal static partial class PtyRunner
{
    /// <summary>
    /// Output that stops in the middle of what could be a secret is held back; after this pause it's shown anyway so
    /// prompts don't hang. A program that pauses longer than this halfway through printing a secret could leak it.
    /// </summary>
    internal static readonly TimeSpan IdleFlush = TimeSpan.FromMilliseconds(300);

    public static Task<RunResult> RunAsync(string command, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TextWriter output, Stream? input, TimeSpan? timeout,
        CancellationToken cancellationToken = default, bool offline = false)
    {
        if (OperatingSystem.IsWindows())
        {
            return RunConPtyAsync(command, args, env, redactions, output, input, timeout, cancellationToken, offline);
        }

        var (program, arguments) = offline ? Sandbox.WrapOffline(command, args) : (command, args.ToList());
        return RunScriptAsync(program, arguments, env, redactions, output, input, timeout, cancellationToken);
    }

    // ---- Windows: ConPTY -------------------------------------------------------------------

    private static async Task<RunResult> RunConPtyAsync(string command, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TextWriter output, Stream? input, TimeSpan? timeout,
        CancellationToken cancellationToken, bool offline)
    {
        var program = SecretRunner.ResolveExecutable(command);
        var commandLine = BuildCommandLine(program, args);
        byte[]? sandbox = null;
        if (offline && OperatingSystem.IsWindows())
        {
            var sid = AppContainerRunner.Prepare(program, Environment.CurrentDirectory);
            sandbox = new byte[sid.BinaryLength];
            sid.GetBinaryForm(sandbox, 0);
        }

        if (!CreatePipe(out var ptyInRead, out var ptyInWrite, 0, 0) || !CreatePipe(out var ptyOutRead, out var ptyOutWrite, 0, 0))
        {
            throw new UnspokenException("Could not create pipes for the terminal.");
        }

        var (width, height) = ConsoleSize();
        if (CreatePseudoConsole(Coord(width, height), ptyInRead, ptyOutWrite, 0, out var pty) != 0)
        {
            throw new UnspokenException("Could not create a pseudo terminal (ConPTY needs Windows 10 1809 or later).");
        }

        // The pseudo console keeps its own copies; ours would keep the output pipe open after the child exits.
        CloseHandle(ptyInRead);
        CloseHandle(ptyOutWrite);

        // Its own kill-on-close job: a timeout kills the whole tree, and so does Unspoken exiting.
        var job = ChildJob.CreateKillOnCloseJob();
        nint processHandle, threadHandle;
        try
        {
            (processHandle, threadHandle) = StartInPty(pty, commandLine, env, command, sandbox);
        }
        catch
        {
            ClosePseudoConsole(pty);
            CloseHandle(ptyInWrite);
            CloseHandle(ptyOutRead);
            CloseHandle(job);
            throw;
        }

        var consoleState = EnterRawMode();
        try
        {
            if (job != 0)
            {
                ChildJob.AssignProcessToJobObject(job, processHandle);
            }

            ResumeThread(threadHandle);

            using var ptyOut = new FileStream(new SafeFileHandle(ptyOutRead, ownsHandle: true), FileAccess.Read, 1);
            // Owned here, not by the input thread: if it were collected after the input ends, the finalizer would close
            // the pseudo console's input and conhost would end the child with a close event (0xC000013A).
            using var ptyIn = new FileStream(new SafeFileHandle(ptyInWrite, ownsHandle: true), FileAccess.Write, 1);
            var redactor = new StreamRedactor(output, redactions);
            var outPump = PumpOutputAsync(ptyOut, redactor);
            StartInputPump(input, ptyIn);

            var deadline = timeout is { } t ? DateTime.UtcNow + t : DateTime.MaxValue;
            var timedOut = false;
            await Task.Run(() =>
            {
                while (WaitForSingleObject(processHandle, 100) != 0)
                {
                    var (w, h) = ConsoleSize();
                    if ((w, h) != (width, height))
                    {
                        (width, height) = (w, h);
                        ResizePseudoConsole(pty, Coord(w, h));
                    }

                    if (DateTime.UtcNow >= deadline || cancellationToken.IsCancellationRequested)
                    {
                        timedOut = !cancellationToken.IsCancellationRequested;
                        if (job != 0)
                        {
                            ChildJob.TerminateJobObject(job, 1);
                        }

                        WaitForSingleObject(processHandle, 5000);
                        break;
                    }
                }
            }, CancellationToken.None).ConfigureAwait(false);

            GetExitCodeProcess(processHandle, out var exitCode);
            ClosePseudoConsole(pty); // ends the output pipe once the remaining output is drained
            pty = 0;
            await outPump.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return new RunResult((int)exitCode, timedOut);
        }
        finally
        {
            RestoreConsole(consoleState);
            if (pty != 0)
            {
                ClosePseudoConsole(pty);
            }

            CloseHandle(threadHandle);
            CloseHandle(processHandle);
            if (job != 0)
            {
                CloseHandle(job);
            }
        }
    }

    private static unsafe (nint Process, nint Thread) StartInPty(nint pty, string commandLine, IReadOnlyDictionary<string, string> env,
        string command, byte[]? appContainerSid)
    {
        var count = appContainerSid is null ? 1 : 2;
        nint size = 0;
        InitializeProcThreadAttributeList(0, count, 0, ref size);
        var attributes = Marshal.AllocHGlobal(size);
        var sid = appContainerSid is null ? default : GCHandle.Alloc(appContainerSid, GCHandleType.Pinned);
        var capabilities = Marshal.AllocHGlobal(sizeof(SecurityCapabilities));
        try
        {
            if (!InitializeProcThreadAttributeList(attributes, count, 0, ref size) ||
                !UpdateProcThreadAttribute(attributes, 0, 0x20016, pty, IntPtr.Size, 0, 0)) // PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
            {
                throw new UnspokenException("Could not attach the pseudo terminal.");
            }

            if (appContainerSid is not null)
            {
                // AppContainer without capabilities: the offline sandbox.
                *(SecurityCapabilities*)capabilities = new SecurityCapabilities { AppContainerSid = sid.AddrOfPinnedObject() };
                if (!UpdateProcThreadAttribute(attributes, 0, 0x20009, capabilities, sizeof(SecurityCapabilities), 0, 0)) // SECURITY_CAPABILITIES
                {
                    throw new UnspokenException("Could not prepare the Windows sandbox.");
                }
            }

            var startup = new StartupInfoEx
            {
                StartupInfo = { cb = (uint)sizeof(StartupInfoEx), dwFlags = 0x100 }, // STARTF_USESTDHANDLES: don't inherit our redirected handles
                lpAttributeList = attributes,
            };

            var block = EnvironmentBlock(env);
            var line = (commandLine + "\0").ToCharArray();
            fixed (char* cmd = line)
            fixed (char* envBlock = block)
            {
                // CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT: joins the job before it runs.
                if (!CreateProcessW(null, cmd, 0, 0, false, 0x4 | 0x400 | 0x80000, envBlock, null, &startup, out var info))
                {
                    throw new UnspokenException($"Could not start '{command}'. Is it installed and on PATH?", ExitCode.NotFound);
                }

                return (info.hProcess, info.hThread);
            }
        }
        finally
        {
            DeleteProcThreadAttributeList(attributes);
            Marshal.FreeHGlobal(attributes);
            Marshal.FreeHGlobal(capabilities);
            if (sid.IsAllocated)
            {
                sid.Free();
            }
        }
    }

    /// <summary>Our environment plus the injected values, as a sorted, double-NUL-terminated UTF-16 block.</summary>
    private static char[] EnvironmentBlock(IReadOnlyDictionary<string, string> extra)
    {
        var vars = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
        {
            vars[(string)e.Key] = (string?)e.Value ?? "";
        }

        foreach (var (key, value) in extra)
        {
            vars[key] = value;
        }

        var sb = new StringBuilder();
        foreach (var (key, value) in vars)
        {
            sb.Append(key).Append('=').Append(value).Append('\0');
        }

        sb.Append('\0');
        var block = new char[sb.Length];
        sb.CopyTo(0, block, sb.Length);
        return block;
    }

    /// <summary>Windows command-line quoting (the rules CommandLineToArgvW and the C runtime use).</summary>
    internal static string BuildCommandLine(string program, IEnumerable<string> args) =>
        string.Join(' ', new[] { program }.Concat(args).Select(Quote));

    internal static string Quote(string arg)
    {
        if (arg.Length > 0 && !arg.Any(c => c is ' ' or '\t' or '\n' or '\v' or '"'))
        {
            return arg;
        }

        var sb = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
                continue;
            }

            sb.Append('\\', c == '"' ? (backslashes * 2) + 1 : backslashes).Append(c);
            backslashes = 0;
        }

        return sb.Append('\\', backslashes * 2).Append('"').ToString();
    }

    private static async Task PumpOutputAsync(Stream source, StreamRedactor redactor)
    {
        var decoder = Encoding.UTF8.GetDecoder();
        var bytes = new byte[8192];
        var chars = new char[Encoding.UTF8.GetMaxCharCount(bytes.Length)];
        while (true)
        {
            var read = source.ReadAsync(bytes, 0, bytes.Length);

            // Hold back a possible secret prefix only briefly, so interactive prompts don't stall.
            while (!read.IsCompleted && await Task.WhenAny(read, Task.Delay(IdleFlush)).ConfigureAwait(false) != read)
            {
                redactor.Flush();
            }

            int n;
            try
            {
                n = await read.ConfigureAwait(false);
            }
            catch (IOException)
            {
                n = 0; // pipe closed
            }

            if (n == 0)
            {
                break;
            }

            var count = decoder.GetChars(bytes, 0, n, chars, 0);
            redactor.Write(chars.AsSpan(0, count));
        }

        redactor.Flush();
    }

    /// <summary>Forwards keystrokes (or a test's input) to the child. A background thread: a blocked console read can't be cancelled.</summary>
    private static void StartInputPump(Stream? input, Stream ptyIn)
    {
        var source = input ?? (OperatingSystem.IsWindows() && !Console.IsInputRedirected ? new ConsoleInput() : Console.OpenStandardInput());
        new Thread(() =>
        {
            var buffer = new byte[1024];
            try
            {
                int n;
                while ((n = source.Read(buffer, 0, buffer.Length)) > 0)
                {
                    ptyIn.Write(buffer, 0, n);
                    ptyIn.Flush();
                }
            }
            catch (IOException)
            {
                // The child exited and closed its input.
            }
            catch (ObjectDisposedException)
            {
            }
        }) { IsBackground = true, Name = "unspoken-tty-input" }.Start();
    }

    /// <summary>Raw bytes (UTF-8, VT sequences included) from the console, read with ReadFile in VT input mode.</summary>
    private sealed class ConsoleInput : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override unsafe int Read(byte[] buffer, int offset, int count)
        {
            fixed (byte* p = &buffer[offset])
            {
                return ReadFile(GetStdHandle(-10), p, (uint)count, out var read, 0) ? (int)read : 0;
            }
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed record ConsoleState(uint InputMode, uint OutputMode, uint InputCp, uint OutputCp, bool HasInput, bool HasOutput);

    private static ConsoleState? EnterRawMode()
    {
        var input = GetStdHandle(-10);
        var output = GetStdHandle(-11);
        var hasInput = !Console.IsInputRedirected && GetConsoleMode(input, out var inMode);
        var hasOutput = !Console.IsOutputRedirected && GetConsoleMode(output, out var outMode);
        if (!hasInput && !hasOutput)
        {
            return null;
        }

        GetConsoleMode(input, out inMode);
        GetConsoleMode(output, out outMode);
        var state = new ConsoleState(inMode, outMode, GetConsoleCP(), GetConsoleOutputCP(), hasInput, hasOutput);
        SetConsoleCP(65001);
        SetConsoleOutputCP(65001);
        if (hasInput)
        {
            SetConsoleMode(input, 0x200); // ENABLE_VIRTUAL_TERMINAL_INPUT only: no line editing, echo or Ctrl+C handling
        }

        if (hasOutput)
        {
            SetConsoleMode(output, outMode | 0x4 | 0x8); // ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN
        }

        return state;
    }

    private static void RestoreConsole(ConsoleState? state)
    {
        if (state is null)
        {
            return;
        }

        if (state.HasInput)
        {
            SetConsoleMode(GetStdHandle(-10), state.InputMode);
        }

        if (state.HasOutput)
        {
            SetConsoleMode(GetStdHandle(-11), state.OutputMode);
        }

        SetConsoleCP(state.InputCp);
        SetConsoleOutputCP(state.OutputCp);
    }

    private static (short Width, short Height) ConsoleSize()
    {
        try
        {
            return Console.IsOutputRedirected ? ((short)120, (short)30) : ((short)Math.Max(20, Console.WindowWidth), (short)Math.Max(5, Console.WindowHeight));
        }
        catch (IOException)
        {
            return (120, 30);
        }
    }

    private static int Coord(short width, short height) => (ushort)width | (height << 16);

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint cb;
        public nint lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public nint lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        public nint AppContainerSid;
        public nint Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public StartupInfo StartupInfo;
        public nint lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreatePipe(out nint read, out nint write, nint attributes, uint size);

    [LibraryImport("kernel32.dll")]
    private static partial int CreatePseudoConsole(int size, nint input, nint output, uint flags, out nint pty);

    [LibraryImport("kernel32.dll")]
    private static partial int ResizePseudoConsole(nint pty, int size);

    [LibraryImport("kernel32.dll")]
    private static partial void ClosePseudoConsole(nint pty);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeProcThreadAttributeList(nint list, int count, int flags, ref nint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UpdateProcThreadAttribute(nint list, uint flags, nint attribute, nint value, nint size, nint previous, nint returnSize);

    [LibraryImport("kernel32.dll")]
    private static partial void DeleteProcThreadAttributeList(nint list);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CreateProcessW(string? application, char* commandLine, nint processAttributes, nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, char* environment, string? currentDirectory, StartupInfoEx* startup,
        out ProcessInformation info);

    [LibraryImport("kernel32.dll")]
    private static partial uint ResumeThread(nint thread);

    [LibraryImport("kernel32.dll")]
    private static partial uint WaitForSingleObject(nint handle, uint milliseconds);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(nint process, out uint exitCode);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetStdHandle(int which);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetConsoleMode(nint handle, out uint mode);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetConsoleMode(nint handle, uint mode);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetConsoleCP();

    [LibraryImport("kernel32.dll")]
    private static partial uint GetConsoleOutputCP();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetConsoleCP(uint codePage);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetConsoleOutputCP(uint codePage);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool ReadFile(nint handle, byte* buffer, uint count, out uint read, nint overlapped);

    // ---- Linux / macOS: script(1) -------------------------------------------------------------

    /// <summary>
    /// script(1) gives the child a pseudo terminal; we forward our keystrokes (terminal in raw mode via stty) and redact its
    /// output. Window resizes aren't forwarded.
    /// </summary>
    private static async Task<RunResult> RunScriptAsync(string command, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TextWriter output, Stream? input, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo("script")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = false,
        };
        if (OperatingSystem.IsMacOS())
        {
            foreach (var a in new[] { "-q", "/dev/null", command }.Concat(args))
            {
                psi.ArgumentList.Add(a);
            }
        }
        else
        {
            foreach (var a in new[] { "-q", "-e", "-c", string.Join(' ', new[] { command }.Concat(args).Select(ShQuote)), "/dev/null" })
            {
                psi.ArgumentList.Add(a);
            }
        }

        foreach (var (key, value) in env)
        {
            psi.Environment[key] = value;
        }

        var saved = Console.IsInputRedirected ? null : Stty("-g", capture: true);
        if (saved is not null)
        {
            Stty("raw -echo", capture: false);
        }

        try
        {
            using var process = Process.Start(psi) ?? throw new UnspokenException("Could not start script(1).");
            var redactor = new StreamRedactor(output, redactions);
            var outPump = PumpOutputAsync(process.StandardOutput.BaseStream, redactor);
            StartInputPump(input, process.StandardInput.BaseStream);
            using var cts = timeout is { } t ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : null;
            cts?.CancelAfter(timeout!.Value);
            var timedOut = false;
            try
            {
                await process.WaitForExitAsync(cts?.Token ?? cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                timedOut = !cancellationToken.IsCancellationRequested;
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            }

            await outPump.ConfigureAwait(false);
            return new RunResult(process.ExitCode, timedOut);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new UnspokenException("'script' was not found; --tty needs it on Linux and macOS (util-linux / BSD).", ExitCode.NotFound);
        }
        finally
        {
            if (saved is not null)
            {
                Stty(saved, capture: false);
            }
        }
    }

    private static string ShQuote(string arg) => "'" + arg.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    /// <summary>Runs stty on our own terminal (stdin inherited, so it acts on the tty).</summary>
    private static string? Stty(string args, bool capture)
    {
        try
        {
            var psi = new ProcessStartInfo("stty") { UseShellExecute = false, RedirectStandardOutput = capture };
            foreach (var a in args.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                psi.ArgumentList.Add(a);
            }

            using var p = Process.Start(psi);
            var text = capture ? p?.StandardOutput.ReadToEnd().Trim() : null;
            p?.WaitForExit();
            return p?.ExitCode == 0 ? text ?? "" : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}
