using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Walks the calling process tree and checks it against an attestation rule. Windows: the matching ancestor's Authenticode
/// signature must be valid and from the required publisher. Linux/macOS: path-based; the program must live in a system
/// location the user (and so an agent) can't write to.
/// </summary>
internal sealed partial class ProcessAttestor : IAgentAttestor
{
    private const int MaxDepth = 32;

    private static readonly string[] ProtectedPrefixes =
        ["/usr/", "/opt/", "/snap/", "/bin/", "/sbin/", "/Applications/", "/System/", "/nix/store/", "/var/lib/flatpak/"];

    public AttestationResult Check(AgentAttestation rule)
    {
        List<string> chain;
        try
        {
            chain = Ancestors();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or UnspokenException)
        {
            return new AttestationResult(false, $"couldn't inspect the calling processes: {ex.Message}");
        }

        foreach (var path in chain)
        {
            if (!Matches(rule, path))
            {
                continue;
            }

            var name = Path.GetFileName(path);
            if (OperatingSystem.IsWindows())
            {
                if (rule.Publisher is null)
                {
                    return new AttestationResult(true, $"runs under {name}");
                }

                return SignedBy(path, rule.Publisher) is { } signer
                    ? new AttestationResult(true, $"runs under {name}, signed by {signer}")
                    : new AttestationResult(false, $"{name} among the callers is not validly signed by {rule.Publisher}");
            }

            return ProtectedPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal))
                ? new AttestationResult(true, $"runs under {path}")
                : new AttestationResult(false, $"{path} is not in a system location, so anything could have put it there");
        }

        var seen = string.Join(" <- ", chain.Select(Path.GetFileName).Take(8));
        return new AttestationResult(false, $"no {string.Join(" / ", rule.Executables)} among the calling processes ({seen})");
    }

    internal static bool Matches(AgentAttestation rule, string path)
    {
        var normalized = path.Replace('\\', '/');
        var name = Path.GetFileName(normalized);
        return rule.Executables.Any(e => e.Contains('/', StringComparison.Ordinal)
            ? normalized.Contains(e, StringComparison.OrdinalIgnoreCase)
            : string.Equals(name, e, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));
    }

    /// <summary>Executable paths of the parent, grandparent, ... (not this process).</summary>
    internal static List<string> Ancestors()
    {
        if (OperatingSystem.IsWindows())
        {
            return WindowsAncestors();
        }

        return OperatingSystem.IsLinux() ? LinuxAncestors() : MacAncestors();
    }

    // ---- Windows ---------------------------------------------------------------------------

    private static List<string> WindowsAncestors()
    {
        var result = new List<string>();
        var (parent, childCreated) = ParentOf((uint)Environment.ProcessId);
        for (var depth = 0; parent != 0 && depth < MaxDepth; depth++)
        {
            var handle = OpenProcess(QueryLimitedInformation, false, parent);
            if (handle == 0)
            {
                break;
            }

            try
            {
                // A parent that started after its child means the PID was reused: the real parent is gone.
                if (!GetProcessTimes(handle, out var created, out _, out _, out _) || created > childCreated)
                {
                    break;
                }

                if (ImagePath(handle) is { } path)
                {
                    result.Add(path);
                }

                childCreated = created;
                parent = ParentPid(handle);
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        return result;
    }

    private static (uint Parent, long Created) ParentOf(uint pid)
    {
        var handle = OpenProcess(QueryLimitedInformation, false, pid);
        if (handle == 0)
        {
            throw new InvalidOperationException("can't open this process");
        }

        try
        {
            GetProcessTimes(handle, out var created, out _, out _, out _);
            return (ParentPid(handle), created);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static unsafe uint ParentPid(nint handle)
    {
        ProcessBasicInformation info;
        return NtQueryInformationProcess(handle, 0, &info, (uint)sizeof(ProcessBasicInformation), out _) == 0
            ? (uint)info.InheritedFromUniqueProcessId
            : 0;
    }

    private static unsafe string? ImagePath(nint handle)
    {
        var buffer = stackalloc char[1024];
        uint size = 1024;
        return QueryFullProcessImageName(handle, 0, buffer, ref size) ? new string(buffer, 0, (int)size) : null;
    }

    /// <summary>The publisher if the file's Authenticode signature is valid and from <paramref name="publisher"/>; else null.</summary>
    internal static unsafe string? SignedBy(string path, string publisher)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        fixed (char* file = path)
        {
            var fileInfo = new WintrustFileInfo { cbStruct = (uint)sizeof(WintrustFileInfo), pcwszFilePath = (nint)file };
            var data = new WintrustData
            {
                cbStruct = (uint)sizeof(WintrustData),
                dwUIChoice = 2, // WTD_UI_NONE
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = (nint)(&fileInfo),
                dwProvFlags = 0x10 | 0x1000, // no revocation check, no network
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            if (WinVerifyTrust(0, &action, &data) != 0)
            {
                return null;
            }
        }

        try
        {
            // The only managed API that reads an Authenticode signer; WinVerifyTrust above already validated the signature.
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            var subject = new X500DistinguishedName(cert.Subject).Format(multiLine: false);
            return subject.Contains($"O={publisher}", StringComparison.Ordinal) || subject.Contains($"CN={publisher}", StringComparison.Ordinal)
                ? publisher
                : null;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    private const uint QueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nint AffinityMask;
        public nint BasePriority;
        public nint UniqueProcessId;
        public nint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(nint handle, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(nint handle, uint flags, char* buffer, ref uint size);

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtQueryInformationProcess(nint handle, int infoClass, ProcessBasicInformation* info, uint length, out uint returned);

    [LibraryImport("wintrust.dll")]
    private static unsafe partial int WinVerifyTrust(nint hwnd, Guid* action, WintrustData* data);

    // ---- Linux / macOS --------------------------------------------------------------------

    private static List<string> LinuxAncestors()
    {
        var result = new List<string>();
        // Hardened mode: start at the client that called the service (its pid comes from the kernel, SO_PEERCRED).
        // The service can't read other users' /proc/<pid>/exe, so attestation fails closed there.
        var (parent, childStart) = LinuxStat(Host.Current.CallerProcessId);
        for (var depth = 0; parent > 1 && depth < MaxDepth; depth++)
        {
            var (grandparent, start) = LinuxStat(parent);
            if (start > childStart)
            {
                break; // PID reused
            }

            if (new FileInfo($"/proc/{parent}/exe").LinkTarget is { } exe)
            {
                result.Add(exe);
            }

            (parent, childStart) = (grandparent, start);
        }

        return result;
    }

    /// <summary>/proc/&lt;pid&gt;/stat: parent pid (field 4) and start time (field 22). The name in parentheses may contain spaces.</summary>
    private static (int Parent, long Start) LinuxStat(int pid)
    {
        var stat = File.ReadAllText($"/proc/{pid}/stat");
        var fields = stat[(stat.LastIndexOf(')') + 2)..].Split(' ');
        return (int.Parse(fields[1], CultureInfo.InvariantCulture), long.Parse(fields[19], CultureInfo.InvariantCulture));
    }

    private static List<string> MacAncestors()
    {
        var result = new List<string>();
        var pid = Environment.ProcessId;
        for (var depth = 0; depth < MaxDepth; depth++)
        {
            var ppid = ToolRunner.Run("/bin/ps", ["-o", "ppid=", "-p", pid.ToString(CultureInfo.InvariantCulture)], timeout: TimeSpan.FromSeconds(5));
            if (ppid.ExitCode != 0 || !int.TryParse(ppid.StdOut.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parent) || parent <= 1)
            {
                break;
            }

            var comm = ToolRunner.Run("/bin/ps", ["-o", "comm=", "-p", parent.ToString(CultureInfo.InvariantCulture)], timeout: TimeSpan.FromSeconds(5));
            if (comm.ExitCode == 0 && comm.StdOut.Trim() is { Length: > 0 } path)
            {
                result.Add(path);
            }

            pid = parent;
        }

        return result;
    }
}

/// <summary>Ready-made attestation rules for common AI tools.</summary>
internal static class AttestationPresets
{
    public static AgentAttestation? Get(string name) => name.ToLowerInvariant() switch
    {
        "vscode" => new AgentAttestation
        {
            Executables = ["Code.exe", "Code - Insiders.exe", "code", "code-insiders", "/Visual Studio Code.app/",
                "/Visual Studio Code - Insiders.app/", "/usr/share/code/", "/usr/share/code-insiders/"],
            Publisher = "Microsoft Corporation",
        },
        "none" => null,
        _ => throw new UnspokenException("--attest takes vscode or none (or use --attest-exe and --attest-publisher).", ExitCode.Usage),
    };
}
