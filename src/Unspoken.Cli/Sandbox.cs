using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>Order matters: a request may only move to a stricter mode than the configured one.</summary>
internal enum SandboxMode
{
    None = 0,
    Proxy = 1,
    Offline = 2,
}

/// <summary>
/// Limits where a child that holds secrets can send them. <b>proxy</b> (default): HTTPS only to the hosts the secrets
/// are bound to, for programs that honour HTTPS_PROXY. <b>offline</b>: no network at all (Windows AppContainer, Linux
/// network namespace, macOS sandbox-exec), for local tools.
/// </summary>
internal static class Sandbox
{
    public static SandboxMode Parse(string? value) => value?.ToLowerInvariant() switch
    {
        null or "" or "proxy" => SandboxMode.Proxy,
        "none" or "off" => SandboxMode.None,
        "offline" => SandboxMode.Offline,
        _ => throw new UnspokenException("Sandbox modes: proxy, offline or none.", ExitCode.Usage),
    };

    public static string Name(SandboxMode mode) => mode.ToString().ToLowerInvariant();

    /// <summary>Agents (and anything typing into a terminal) may tighten the configured mode, never loosen it.</summary>
    public static SandboxMode Effective(SandboxMode configured, string? requested)
    {
        if (requested is null)
        {
            return configured;
        }

        var mode = Parse(requested);
        return mode >= configured
            ? mode
            : throw new UnspokenException(
                $"The sandbox is set to '{Name(configured)}'; a command can't ask for less. A human can change it: unspoken config set sandbox {Name(mode)}",
                ExitCode.Denied);
    }

    public static async Task<RunResult> RunAsync(SandboxMode mode, string command, IReadOnlyList<string> args, PreparedRun prepared,
        TextWriter stdout, TextWriter stderr, RunOptions options, CancellationToken cancellationToken = default)
    {
        if (mode == SandboxMode.Offline)
        {
            if (OperatingSystem.IsWindows())
            {
                return await AppContainerRunner.RunAsync(command, args, prepared.Environment, prepared.Redactions, stdout, stderr, options,
                    cancellationToken).ConfigureAwait(false);
            }

            var (wrapper, wrapped) = WrapOffline(command, args);
            try
            {
                return await SecretRunner.RunAsync(wrapper, wrapped, prepared.Environment, prepared.Redactions, stdout, stderr, options,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (UnspokenException ex) when (ex.Code == ExitCode.NotFound)
            {
                throw new UnspokenException($"'--sandbox offline' needs '{wrapper}' on this system.", ExitCode.NotFound);
            }
        }

        if (mode == SandboxMode.None || prepared.Environment.Count == 0)
        {
            return await SecretRunner.RunAsync(command, args, prepared.Environment, prepared.Redactions, stdout, stderr, options,
                cancellationToken).ConfigureAwait(false);
        }

        await using var proxy = EgressProxy.Start(prepared.AllowedHosts ?? []);
        var env = new Dictionary<string, string>(prepared.Environment, StringComparer.Ordinal);
        foreach (var (key, value) in proxy.Environment())
        {
            env[key] = value;
        }

        var result = await SecretRunner.RunAsync(command, args, env, prepared.Redactions, stdout, stderr, options, cancellationToken)
            .ConfigureAwait(false);
        ReportRefused(proxy, prepared, stderr);
        return result;
    }

    /// <summary>Linux/macOS: the command wrapped so it runs without network.</summary>
    public static (string Command, List<string> Args) WrapOffline(string command, IReadOnlyList<string> args) =>
        OperatingSystem.IsMacOS()
            ? ("sandbox-exec", ["-p", "(version 1)(allow default)(deny network-outbound (remote ip))", command, .. args])
            : ("unshare", ["--user", "--map-root-user", "--net", "--", command, .. args]);

    /// <summary>For --tty: the proxy's environment (the caller keeps the proxy alive for the run).</summary>
    public static EgressProxy? StartProxy(SandboxMode mode, PreparedRun prepared) =>
        mode == SandboxMode.Proxy && prepared.Environment.Count > 0 ? EgressProxy.Start(prepared.AllowedHosts ?? []) : null;

    public static void ReportRefused(EgressProxy proxy, PreparedRun prepared, TextWriter stderr)
    {
        foreach (var destination in proxy.Refused)
        {
            var host = destination.EndsWith(":443", StringComparison.Ordinal) ? destination[..^4] : destination;
            stderr.WriteLine($"unspoken: blocked a connection to {destination}: it isn't bound to the injected secrets " +
                             $"({string.Join(", ", prepared.Secrets)}). If that's expected, a human can run: unspoken allow-host <secret> {host}");
        }
    }
}

/// <summary>
/// Windows 'offline' sandbox: the child runs in an AppContainer without capabilities, so it has no network (loopback
/// included). It can read Windows and Program Files; the working directory (and the program's folder, read-only) are
/// granted to the sandbox once, which also means the sandbox can't read the rest of the user profile.
/// </summary>
[SupportedOSPlatform("windows")]
internal static partial class AppContainerRunner
{
    public const string ContainerName = "Unspoken.Sandbox";

    public static async Task<RunResult> RunAsync(string command, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env,
        IReadOnlyList<KeyValuePair<string, string>> redactions, TextWriter stdout, TextWriter stderr, RunOptions options,
        CancellationToken cancellationToken)
    {
        var program = SecretRunner.ResolveExecutable(command);
        if (!File.Exists(program))
        {
            throw new UnspokenException($"Could not start '{command}'. Is it installed and on PATH?", ExitCode.NotFound);
        }

        var cwd = Path.GetFullPath(options.WorkingDirectory ?? Environment.CurrentDirectory);
        var sid = Prepare(program, cwd);

        var job = ChildJob.CreateKillOnCloseJob();
        var (process, thread, outRead, errRead) = Start(program, args, env, cwd, sid, options.InheritStdin);
        try
        {
            if (job != 0)
            {
                ChildJob.AssignProcessToJobObject(job, process);
            }

            ResumeThread(thread);
            using var outStream = new FileStream(new SafeFileHandle(outRead, ownsHandle: true), FileAccess.Read, 1);
            using var errStream = new FileStream(new SafeFileHandle(errRead, ownsHandle: true), FileAccess.Read, 1);
            var outPump = PumpAsync(outStream, new StreamRedactor(stdout, redactions));
            var errPump = PumpAsync(errStream, new StreamRedactor(stderr, redactions));

            var deadline = options.Timeout is { } t ? DateTime.UtcNow + t : DateTime.MaxValue;
            var timedOut = false;
            await Task.Run(() =>
            {
                while (WaitForSingleObject(process, 100) != 0)
                {
                    if (DateTime.UtcNow >= deadline || cancellationToken.IsCancellationRequested)
                    {
                        timedOut = !cancellationToken.IsCancellationRequested;
                        if (job != 0)
                        {
                            ChildJob.TerminateJobObject(job, 1);
                        }

                        WaitForSingleObject(process, 5000);
                        break;
                    }
                }
            }, CancellationToken.None).ConfigureAwait(false);

            GetExitCodeProcess(process, out var exitCode);
            await Task.WhenAll(outPump, errPump).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return new RunResult((int)exitCode, timedOut);
        }
        finally
        {
            CloseHandle(thread);
            CloseHandle(process);
            if (job != 0)
            {
                CloseHandle(job);
            }
        }
    }

    /// <summary>The sandbox SID, with the working folder (read/write) and the program's folder (read) granted to it.</summary>
    internal static SecurityIdentifier Prepare(string program, string cwd)
    {
        var sid = ContainerSid();
        Grant(cwd, sid, FileSystemRights.Modify);
        var programDir = Path.GetDirectoryName(program)!;
        if (!IsSystemLocation(programDir))
        {
            Grant(programDir, sid, FileSystemRights.ReadAndExecute);
        }

        return sid;
    }

    /// <summary>The sandbox's AppContainer SID (the profile is created on first use).</summary>
    internal static SecurityIdentifier ContainerSid()
    {
        var hr = CreateAppContainerProfile(ContainerName, "Unspoken sandbox", "Runs commands that hold secrets without network access.", 0, 0,
            out var sid);
        if (hr == unchecked((int)0x800700B7)) // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
        {
            hr = DeriveAppContainerSidFromAppContainerName(ContainerName, out sid);
        }

        if (hr != 0)
        {
            throw new UnspokenException($"Could not create the Windows sandbox (AppContainer, 0x{hr:X8}).");
        }

        try
        {
            return new SecurityIdentifier(sid);
        }
        finally
        {
            FreeSid(sid);
        }
    }

    /// <summary>Adds an inheritable allow rule for the sandbox once (Windows propagates it to existing files).</summary>
    internal static void Grant(string directory, SecurityIdentifier sid, FileSystemRights rights)
    {
        var dir = new DirectoryInfo(directory);
        var acl = dir.GetAccessControl();
        var present = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
            .Any(r => r.IdentityReference == sid && r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & rights) == rights);
        if (present)
        {
            return;
        }

        acl.AddAccessRule(new FileSystemAccessRule(sid, rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        try
        {
            dir.SetAccessControl(acl);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            throw new UnspokenException($"Could not give the sandbox access to {directory}: {ex.Message}", ExitCode.Denied);
        }

        Terminal.Info($"unspoken: the offline sandbox may now use {directory} ({(rights == FileSystemRights.Modify ? "read/write" : "read")}).");
    }

    private static bool IsSystemLocation(string directory)
    {
        var full = Path.GetFullPath(directory).TrimEnd('\\') + "\\";
        return new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Where(p => p.Length > 0)
            .Any(p => full.StartsWith(p.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
    }

    private static unsafe (nint Process, nint Thread, nint OutRead, nint ErrRead) Start(string program, IReadOnlyList<string> args,
        IReadOnlyDictionary<string, string> env, string cwd, SecurityIdentifier sid, bool inheritStdin)
    {
        if (!CreatePipe(out var outRead, out var outWrite, 0, 0) || !CreatePipe(out var errRead, out var errWrite, 0, 0))
        {
            throw new UnspokenException("Could not create pipes for the sandboxed command.");
        }

        var stdin = OpenStdin(inheritStdin);
        nint[] handles = [stdin, outWrite, errWrite];
        foreach (var h in handles)
        {
            SetHandleInformation(h, 1, 1); // HANDLE_FLAG_INHERIT, limited to exactly these by the handle list below
        }

        var sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        nint size = 0;
        InitializeProcThreadAttributeList(0, 2, 0, ref size);
        var attributes = Marshal.AllocHGlobal(size);
        try
        {
            fixed (byte* sidPtr = sidBytes)
            fixed (nint* handleList = handles)
            {
                var capabilities = new SecurityCapabilities { AppContainerSid = (nint)sidPtr }; // no capabilities: no network
                if (!InitializeProcThreadAttributeList(attributes, 2, 0, ref size) ||
                    !UpdateProcThreadAttribute(attributes, 0, 0x20009, (nint)(&capabilities), sizeof(SecurityCapabilities), 0, 0) || // SECURITY_CAPABILITIES
                    !UpdateProcThreadAttribute(attributes, 0, 0x20002, (nint)handleList, handles.Length * IntPtr.Size, 0, 0)) // HANDLE_LIST
                {
                    throw new UnspokenException("Could not prepare the Windows sandbox.");
                }

                var startup = new StartupInfoEx
                {
                    StartupInfo = { cb = (uint)sizeof(StartupInfoEx), dwFlags = 0x100, hStdInput = stdin, hStdOutput = outWrite, hStdError = errWrite },
                    lpAttributeList = attributes,
                };
                var block = EnvironmentBlock(env);
                var line = (PtyRunner.BuildCommandLine(program, args) + "\0").ToCharArray();
                fixed (char* cmd = line)
                fixed (char* envBlock = block)
                {
                    // CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT: joins the job before it runs.
                    if (!CreateProcessW(null, cmd, 0, 0, true, 0x4 | 0x400 | 0x80000, envBlock, cwd, &startup, out var info))
                    {
                        CloseHandle(outRead);
                        CloseHandle(errRead);
                        throw new UnspokenException(
                            $"Could not start '{Path.GetFileName(program)}' in the sandbox (error {Marshal.GetLastPInvokeError()}).", ExitCode.NotFound);
                    }

                    return (info.hProcess, info.hThread, outRead, errRead);
                }
            }
        }
        finally
        {
            DeleteProcThreadAttributeList(attributes);
            Marshal.FreeHGlobal(attributes);
            foreach (var h in handles)
            {
                CloseHandle(h); // the child has its own copies; ours would keep the pipes open
            }
        }
    }

    private static nint OpenStdin(bool inherit)
    {
        var current = GetCurrentProcess();
        if (inherit && GetStdHandle(-10) is var stdin and not 0 and not -1 &&
            DuplicateHandle(current, stdin, current, out var copy, 0, false, 2)) // DUPLICATE_SAME_ACCESS
        {
            return copy;
        }

        var nul = CreateFileW("NUL", 0x80000000, 3, 0, 3, 0, 0); // GENERIC_READ, share read/write, OPEN_EXISTING
        return nul;
    }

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

        return sb.Append('\0').ToString().ToCharArray();
    }

    private static async Task PumpAsync(Stream stream, StreamRedactor redactor)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var buffer = new char[4096];
        int n;
        try
        {
            while ((n = await reader.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                redactor.Write(buffer.AsSpan(0, n));
            }
        }
        catch (IOException)
        {
            // Broken pipe: the child is gone.
        }

        redactor.Flush();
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
    private struct StartupInfo
    {
        public uint cb;
        public nint lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public nint lpReserved2, hStdInput, hStdOutput, hStdError;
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

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int CreateAppContainerProfile(string name, string displayName, string description, nint capabilities, uint count,
        out nint sid);

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int DeriveAppContainerSidFromAppContainerName(string name, out nint sid);

    [LibraryImport("advapi32.dll")]
    private static partial nint FreeSid(nint sid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreatePipe(out nint read, out nint write, nint attributes, uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetHandleInformation(nint handle, uint mask, uint flags);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetStdHandle(int which);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(nint sourceProcess, nint source, nint targetProcess, out nint target, uint access,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeProcThreadAttributeList(nint list, int count, int flags, ref nint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UpdateProcThreadAttribute(nint list, uint flags, nint attribute, nint value, nint size, nint previous, nint returnSize);

    [LibraryImport("kernel32.dll")]
    private static partial void DeleteProcThreadAttributeList(nint list);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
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
}
