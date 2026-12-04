using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// 'unspoken service install | uninstall | status | daemon | unit'. Hardened mode moves the vault and the unlocked
/// session into a system service running as its own OS account, so agents running as the user can't read them.
/// </summary>
internal static partial class ServiceCommands
{
    public const string InstallDir = "/usr/local/lib/unspoken";
    public const string UnitPath = "/etc/systemd/system/unspoken.service";

    public static async Task<int> RunAsync(string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "status";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "status" => Status(),
            "install" => Install(args),
            "uninstall" => Uninstall(args),
            "unit" => PrintUnit(),
            "daemon" => await Daemon(args).ConfigureAwait(false),
            // Run by install/uninstall AS the user (via setpriv), never by root on the user's files:
            "__export" or "__finish" or "__import" when args.Length == 1 => Migration.RunHelper(sub, args[0]),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    private static async Task<int> Daemon(string[] args)
    {
        var a = ParsedArgs.Parse(args, ["--config"], []);
        var settings = a.Get("--config") is { } path ? ServiceSettings.Load(path)
            : ServiceSettings.Installed() ?? ServiceSettings.Defaults;
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Cancel();
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => stop.Cancel();
        return await Cli.Service.Daemon.RunAsync(settings, stop.Token).ConfigureAwait(false);
    }

    private static int Status()
    {
        var settings = ServiceSettings.Installed();
        if (settings is null)
        {
            Console.WriteLine("Mode:     portable (vault and session belong to your user account)");
            Terminal.Info(OperatingSystem.IsLinux()
                ? "Agents that run shell commands as you can read an unlocked session. For protection against that: sudo unspoken service install"
                : "Hardened mode (a separate service account) is available on Linux so far.");
            return 0;
        }

        Console.WriteLine("Mode:     hardened (vault and session live in the Unspoken service, account '" + settings.ServiceUser + "')");
        var risks = RootEquivalence.Find(Environment.UserName, Host.Current.ListSudoRules());
        Console.WriteLine(risks.Length == 0
            ? $"Protects: yes, for '{Environment.UserName}' (no root-equivalent groups found)"
            : $"Protects: NO, for '{Environment.UserName}' ({RootEquivalence.Short(risks)})");
        if (risks.Length > 0)
        {
            Terminal.Warn(RootEquivalence.Explain(Environment.UserName, risks));
        }

        Console.WriteLine($"Socket:   {settings.Socket}");
        Console.WriteLine($"Client:   {settings.ClientPath}");
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Connect(new UnixDomainSocketEndPoint(settings.Socket));
            Console.WriteLine("Service:  running");
            return 0;
        }
        catch (SocketException)
        {
            Console.WriteLine("Service:  NOT running (sudo systemctl start unspoken)");
            return (int)ExitCode.Locked;
        }
    }

    private static int PrintUnit()
    {
        Console.Write(RenderUnit(Path.Combine(InstallDir, "unspoken"), ServiceSettings.DefaultServiceUser));
        return 0;
    }

    /// <summary>The systemd unit. The worker needs the network (vault sources, HTTP broker) but nothing in /home.</summary>
    internal static string RenderUnit(string binary, string user) => $"""
        [Unit]
        Description=Unspoken - agent-safe secrets broker (hardened mode)
        Documentation=https://github.com/
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        User={user}
        Group={user}
        ExecStart={binary} service daemon
        Restart=on-failure
        RestartSec=2
        UMask=0077
        RuntimeDirectory=unspoken
        RuntimeDirectoryMode=0755
        StateDirectory=unspoken
        StateDirectoryMode=0700
        Environment=DOTNET_CLI_TELEMETRY_OPTOUT=1
        NoNewPrivileges=yes
        ProtectSystem=strict
        ProtectHome=yes
        PrivateTmp=yes
        PrivateDevices=yes
        ProtectKernelTunables=yes
        ProtectKernelModules=yes
        ProtectKernelLogs=yes
        ProtectControlGroups=yes
        ProtectClock=yes
        ProtectHostname=yes
        ProtectProc=default
        RestrictSUIDSGID=yes
        RestrictRealtime=yes
        RestrictNamespaces=yes
        LockPersonality=yes
        CapabilityBoundingSet=
        AmbientCapabilities=
        SystemCallArchitectures=native
        RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

        [Install]
        WantedBy=multi-user.target

        """.Replace("Documentation=https://github.com/\n", "", StringComparison.Ordinal);

    // ---- install ---------------------------------------------------------------------------------

    private static int Install(string[] args)
    {
        var a = ParsedArgs.Parse(args, ["--binary", "--user", "--from"], ["--no-migrate", "--yes", "--accept-root-equivalent"]);
        RequireRootOnLinux("install");

        var settings = ServiceSettings.Defaults;
        var source = a.Get("--binary") ?? Environment.ProcessPath
            ?? throw new UnspokenException("Can't find this program's path; pass --binary <path-to-unspoken>.", ExitCode.Usage);
        if (Path.GetFileNameWithoutExtension(source).Equals("dotnet", StringComparison.OrdinalIgnoreCase) || !File.Exists(source))
        {
            throw new UnspokenException("Install needs the published single-file binary: sudo unspoken service install --binary /path/to/unspoken",
                ExitCode.Usage);
        }

        var user = a.Get("--user") ?? Environment.GetEnvironmentVariable("SUDO_USER");
        Terminal.Info("Installing Unspoken hardened mode:");
        Terminal.Info($"  - service account '{settings.ServiceUser}', vaults in {settings.DataDir} (readable only by it)");
        Terminal.Info($"  - binary {InstallDir}/unspoken (root-owned), client {settings.ClientPath}");
        Terminal.Info($"  - systemd unit {UnitPath}, socket {settings.Socket}");
        if (user is not null && !a.Has("--no-migrate"))
        {
            Terminal.Info(Migration.LookUp(user) is { } account && HasServiceData(settings, account)
                ? $"  - keep the vault the service already has for {user} (this is an update)"
                : $"  - move {user}'s existing vault into the service");
        }

        var risks = user is null ? [] : RootEquivalence.FindAsRoot(user);
        if (risks.Length > 0)
        {
            Terminal.Info();
            Terminal.Warn(RootEquivalence.Explain(user!, risks));
            if (!a.Has("--accept-root-equivalent"))
            {
                if (a.Has("--yes") || !Terminal.IsInteractive)
                {
                    throw new UnspokenException("Not installing: it wouldn't protect '" + user + "'. Fix the above first, or install anyway " +
                                                "with --accept-root-equivalent.", ExitCode.Usage);
                }

                if (!Terminal.Confirm("Install anyway (it won't protect this user until that's fixed)?", defaultYes: false))
                {
                    return (int)ExitCode.Error;
                }
            }
        }

        if (!a.Has("--yes") && risks.Length == 0 && !Terminal.Confirm("Continue?", defaultYes: true))
        {
            return (int)ExitCode.Error;
        }

        // 1. Root-owned binary: the service must never run a file the user (or an agent) could replace.
        Directory.CreateDirectory(InstallDir);
        var binary = Path.Combine(InstallDir, "unspoken");
        if (!Path.GetFullPath(source).Equals(binary, StringComparison.Ordinal))
        {
            File.Copy(source, binary + ".new", overwrite: true);
            File.Move(binary + ".new", binary, overwrite: true);
        }

        Cli.Service.Daemon.Chmod(binary, (UnixFileMode)0b111_101_101);
        if (File.Exists(settings.ClientPath) || new FileInfo(settings.ClientPath).LinkTarget is not null)
        {
            File.Delete(settings.ClientPath);
        }

        File.CreateSymbolicLink(settings.ClientPath, binary);

        // 2. Service account.
        if (Exec("id", ["-u", settings.ServiceUser]).Code != 0)
        {
            var shell = new[] { "/usr/sbin/nologin", "/usr/bin/nologin", "/sbin/nologin" }.FirstOrDefault(File.Exists) ?? "/bin/false";
            Check(Exec("useradd", ["--system", "--user-group", "--home-dir", settings.DataDir, "--no-create-home", "--shell", shell,
                settings.ServiceUser]), "useradd");
        }

        // 3. Unit, start, wait for the socket.
        Directory.CreateDirectory(Path.GetDirectoryName(UnitPath)!);
        File.WriteAllText(UnitPath, RenderUnit(binary, settings.ServiceUser));
        Check(Exec("systemctl", ["daemon-reload"]), "systemctl daemon-reload");

        // 4. Move the user's vault in before the service starts serving it.
        string? migratedFrom = null;
        if (user is not null && !a.Has("--no-migrate"))
        {
            migratedFrom = Migrate(settings, binary, user, a.Get("--from"));
        }

        Check(Exec("systemctl", ["enable", "--now", "unspoken.service"]), "systemctl enable --now unspoken");
        if (!WaitForSocket(settings.Socket, TimeSpan.FromSeconds(15)))
        {
            throw new UnspokenException("The service didn't start. See: journalctl -u unspoken");
        }

        // 5. Last: clients switch to hardened mode as soon as this file exists.
        Directory.CreateDirectory("/etc/unspoken");
        File.WriteAllText(ServiceSettings.SystemConfig, settings.ToJson());
        Cli.Service.Daemon.Chmod(ServiceSettings.SystemConfig, (UnixFileMode)0b110_100_100);

        Terminal.Info();
        Terminal.Info(risks.Length == 0
            ? "Hardened mode is on. Every 'unspoken' command now runs inside the service."
            : $"Hardened mode is installed, but it does NOT protect '{user}' yet ({RootEquivalence.Short(risks)}). " +
              "Check again after fixing it: unspoken service status");
        Terminal.Info("Next, as your normal user:");
        Terminal.Info("  unspoken unlock                         (sessions now live in the service, not in your account)");
        Terminal.Info("  unspoken mcp install <client>           (again, so your AI tools start the root-owned client)");
        Terminal.Info("  unspoken config set human-proof fido2   (recommended: a password typed on a desktop shared with agents");
        Terminal.Info("                                           can be keylogged; a key touch can't)");
        if (migratedFrom is not null)
        {
            Terminal.Warn($"Your old vault folder was renamed to {migratedFrom}. It's still encrypted, but an agent could copy it and try " +
                          $"to guess your password offline. Once everything works, delete it: rm -rf '{migratedFrom}'");
        }

        return 0;
    }

    private static bool HasServiceData(ServiceSettings settings, Migration.UserAccount user) =>
        settings.UserDataDir(user.Uid) is var dir && Directory.Exists(dir) && Directory.EnumerateFileSystemEntries(dir).Any();

    /// <summary>Copies the user's portable vault into the service's folder for their uid. Returns where the old folder went.</summary>
    private static string? Migrate(ServiceSettings settings, string binary, string userName, string? from)
    {
        if (Migration.LookUp(userName) is not { } user || user.Uid == 0)
        {
            Terminal.Warn($"No (non-root) user '{userName}'; nothing migrated.");
            return null;
        }

        var source = from ?? Path.Combine(user.Home, ".local", "share", "unspoken");
        var target = settings.UserDataDir(user.Uid);
        if (HasServiceData(settings, user))
        {
            // Only a stat: root never opens paths in the user's home. Mention the home folder only if there is one.
            if (File.Exists(Path.Combine(source, "vault.json")))
            {
                Terminal.Warn($"Kept the vault the service already has for '{user.Name}'. There is also a vault at {source}, which " +
                              "hardened mode doesn't use and agents can copy; move what you need, then delete it.");
            }

            return null;
        }

        Directory.CreateDirectory(Path.Combine(settings.DataDir, "users"));
        string moved;
        try
        {
            moved = Migration.IntoService(binary, user, source, target, $"/run/user/{user.Uid}/unspoken")!;
        }
        catch (UnspokenException ex)
        {
            if (Directory.Exists(target))
            {
                Directory.Delete(target, recursive: true); // root-created; holds only what we just wrote
            }

            Terminal.Info($"  Not migrated ({ex.Message}). '{user.Name}' can start fresh with 'unspoken setup'.");
            return null;
        }

        Check(Exec("chown", ["-R", $"{settings.ServiceUser}:{settings.ServiceUser}", settings.DataDir]), "chown");
        Check(Exec("chmod", ["-R", "go-rwx", settings.DataDir]), "chmod");
        Terminal.Info($"  Moved {user.Name}'s vault into the service ({target}).");
        return moved;
    }

    // ---- uninstall -------------------------------------------------------------------------------

    private static int Uninstall(string[] args)
    {
        var a = ParsedArgs.Parse(args, [], ["--yes"]);
        RequireRootOnLinux("uninstall");
        var settings = ServiceSettings.Installed() ?? ServiceSettings.Defaults;
        Terminal.Info("Removing hardened mode. Each user's vault is copied back to their account (portable mode).");
        if (!a.Has("--yes") && !Terminal.Confirm("Continue?", defaultYes: false))
        {
            return (int)ExitCode.Error;
        }

        File.Delete(ServiceSettings.SystemConfig); // clients go back to portable mode first
        if (Directory.Exists("/etc/unspoken") && !Directory.EnumerateFileSystemEntries("/etc/unspoken").Any())
        {
            Directory.Delete("/etc/unspoken");
        }

        Exec("systemctl", ["disable", "--now", "unspoken.service"]);
        File.Delete(UnitPath);
        Exec("systemctl", ["daemon-reload"]);

        var users = Path.Combine(settings.DataDir, "users");
        if (Directory.Exists(users))
        {
            foreach (var dir in Directory.EnumerateDirectories(users))
            {
                RestoreToUser(Path.Combine(InstallDir, "unspoken"), dir);
            }
        }

        if (new FileInfo(settings.ClientPath).LinkTarget is not null)
        {
            File.Delete(settings.ClientPath);
        }

        File.Delete(Path.Combine(InstallDir, "unspoken"));
        Terminal.Info($"Service data kept at {settings.DataDir} (delete it once you've checked the restored vaults).");

        Terminal.Info("Hardened mode removed. Put a portable 'unspoken' binary on your PATH and run 'unspoken unlock'.");
        return 0;
    }

    private static void RestoreToUser(string binary, string dir)
    {
        if (Migration.LookUp(Path.GetFileName(dir)) is not { } user || user.Uid == 0 || !File.Exists(Path.Combine(dir, "vault.json")))
        {
            return;
        }

        var target = Path.Combine(user.Home, ".local", "share", "unspoken");
        try
        {
            Migration.IntoHome(binary, user, dir, target);
            Terminal.Info($"  Restored {user.Name}'s vault to {target}.");
        }
        catch (UnspokenException ex)
        {
            Terminal.Warn($"{user.Name}'s vault stays in {dir}: {ex.Message}");
        }
    }

    // ---- helpers ---------------------------------------------------------------------------------

    private static void RequireRootOnLinux(string what)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new UnspokenException("Hardened mode is available on Linux so far (Windows and macOS are planned).", ExitCode.Usage);
        }

        if (Geteuid() != 0)
        {
            throw new UnspokenException($"'service {what}' changes the system; run it with sudo: sudo {Environment.ProcessPath ?? "unspoken"} service {what}",
                ExitCode.Usage);
        }

        if (!Directory.Exists("/run/systemd/system"))
        {
            throw new UnspokenException("Hardened mode needs systemd. Without it, run 'unspoken service daemon' as a dedicated user under your " +
                                        "init system and write /etc/unspoken/service.json yourself (see 'unspoken service unit').",
                ExitCode.Usage);
        }
    }

    private static bool WaitForSocket(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                socket.Connect(new UnixDomainSocketEndPoint(path));
                return true;
            }
            catch (SocketException)
            {
                Thread.Sleep(250);
            }
        }

        return false;
    }

    private static (int Code, string Output) Exec(string file, string[] args)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        try
        {
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd();
            var error = p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, p.ExitCode == 0 ? output : output + error);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return (127, $"{file} not found");
        }
    }

    private static void Check((int Code, string Output) result, string what)
    {
        if (result.Code != 0)
        {
            throw new UnspokenException($"{what} failed: {result.Output.Trim()}");
        }
    }

    [LibraryImport("libc", EntryPoint = "geteuid")]
    private static partial uint Geteuid();

    private const string Usage = """
        Usage:
          unspoken service status                 Portable or hardened mode, and whether the service runs
          sudo unspoken service install [--user name] [--from dir] [--no-migrate] [--binary path] [--yes]
                Hardened mode (Linux, systemd): vault and session move into a service running as its own account,
                so agents running as you can't read them. Moves your existing vault in.
          sudo unspoken service uninstall [--yes]  Back to portable mode (vaults are copied back to their users)
          unspoken service unit                   Print the systemd unit
          unspoken service daemon [--config f]    The service itself (systemd runs this)
        """;
}
