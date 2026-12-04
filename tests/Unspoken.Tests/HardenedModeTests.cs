using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using Unspoken.Cli;
using Unspoken.Cli.Service;
using Unspoken.Core;
using Xunit;

namespace Unspoken.Tests;

/// <summary>A real daemon process (as the test user) with its own data folders; clients run in-process.</summary>
public sealed class ServiceFixture : IDisposable
{
    private readonly Process _daemon;

    public ServiceFixture()
    {
        // Unix socket paths are limited to ~108 bytes, so the socket gets a short folder of its own.
        var shortBase = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") is { Length: > 0 } run && Directory.Exists(run) ? run : "/tmp";
        SocketDir = Path.Combine(shortBase, "unspoken-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(SocketDir);
        Root = Path.Combine(AppContext.BaseDirectory, "testdata", "service-" + Guid.NewGuid().ToString("N"));
        Settings = new ServiceSettings(Path.Combine(SocketDir, "s"), Path.Combine(Root, "data"), Path.Combine(Root, "run"),
            Path.Combine(AppContext.BaseDirectory, "unspoken"), Environment.UserName);
        Directory.CreateDirectory(Root);
        var config = Path.Combine(Root, "service.json");
        File.WriteAllText(config, Settings.ToJson());

        var psi = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "unspoken")) { UseShellExecute = false, RedirectStandardError = true };
        foreach (var arg in new[] { "service", "daemon", "--config", config })
        {
            psi.ArgumentList.Add(arg);
        }

        _daemon = Process.Start(psi)!;
        _daemon.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null)
            {
                lock (Log)
                {
                    Log.AppendLine(e.Data);
                }
            }
        };
        _daemon.BeginErrorReadLine();

        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (true)
        {
            using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                probe.Connect(new UnixDomainSocketEndPoint(Settings.Socket));
                break;
            }
            catch (SocketException) when (DateTime.UtcNow < deadline)
            {
                Thread.Sleep(100);
            }
        }

        Run(["setup", "--password-stdin", "--yes", "--no-popup"], stdin: TestHome.Password + "\n").AssertOk();
    }

    public string Root { get; }
    public string SocketDir { get; }
    internal ServiceSettings Settings { get; }
    public StringBuilder Log { get; } = new();

    public string UserData => Settings.UserDataDir(Uid());

    internal static uint Uid() => uint.Parse(RunTool("id", "-u"), System.Globalization.CultureInfo.InvariantCulture);

    internal static string RunTool(string file, params string[] args)
    {
        var psi = new ProcessStartInfo(file) { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd().Trim();
        p.WaitForExit();
        return output;
    }

    internal ClientResult Run(string[] args, string stdin = "", bool tty = false, IHost? local = null,
        Dictionary<string, string>? env = null, string? cwd = null)
    {
        var stdout = new MemoryStream();
        var stderr = new MemoryStream();
        var io = new ClientIo
        {
            Stdin = new MemoryStream(Encoding.UTF8.GetBytes(stdin)),
            Stdout = stdout,
            Stderr = stderr,
            StdinIsTerminal = tty,
            StdoutIsTerminal = tty,
            CurrentDirectory = cwd ?? Root,
            Environment = env ?? new Dictionary<string, string>(),
            Local = local ?? new FakeLocal(),
        };
        var run = HardenedClient.RunAsync(Settings, args, io, protectProcess: false);
        Assert.True(run.Wait(TimeSpan.FromSeconds(60)), "client timed out. Daemon log:\n" + Log);
        return new ClientResult(run.Result, Encoding.UTF8.GetString(stdout.ToArray()), Encoding.UTF8.GetString(stderr.ToArray()));
    }

    public void Dispose()
    {
        try
        {
            _daemon.Kill(entireProcessTree: true);
            _daemon.WaitForExit();
        }
        catch (InvalidOperationException)
        {
            // Already gone.
        }

        _daemon.Dispose();
        foreach (var dir in new[] { Root, SocketDir })
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }
}

internal sealed record ClientResult(int Code, string Stdout, string Stderr)
{
    public ClientResult AssertOk()
    {
        Assert.True(Code == 0, $"exit {Code}\nstdout: {Stdout}\nstderr: {Stderr}");
        return this;
    }
}

/// <summary>User-side actions recorded instead of opening real windows / clipboards.</summary>
internal sealed class FakeLocal : IHost
{
    public List<string> Calls { get; } = [];
    public Dictionary<string, string> Files { get; } = new();
    public bool IsRemote => false;
    public bool StdinIsTerminal => false;
    public bool StdoutIsTerminal => false;
    public string CurrentDirectory => "/";
    public int CallerProcessId => Environment.ProcessId;
    public (int Width, int Height) WindowSize => (80, 24);
    public bool KeyAvailable => false;
    public Stream OpenStdin() => Stream.Null;
    public Stream OpenStdout() => Stream.Null;
    public ConsoleKeyInfo ReadKey() => throw new NotSupportedException();
    public string? ReadLine() => null;
    public char[]? ReadHiddenLine(int maxLength) => null;
    public void SetMode(TerminalMode mode) => Calls.Add($"mode {mode}");
    public void SetTitle(string title) => Calls.Add($"title {title}");
    public void Clear() => Calls.Add("clear");
    public bool OpenWindow(string[] unspokenArgs)
    {
        Calls.Add("window " + string.Join(' ', unspokenArgs));
        return false;
    }

    public void CopyToClipboard(string value, int seconds) => Calls.Add($"clipboard {value.Length} chars");
    public void OpenBrowser(string url) => Calls.Add("browser " + url);
    public bool HasTool(string tool) => false;
    public string? SudoRules { get; set; }
    public string? ListSudoRules() => SudoRules;
    public string RunTool(string tool, string[] args, string stdin) => throw new NotSupportedException();
    public bool UserFileExists(string path) => Files.ContainsKey(path);
    public string ReadUserFile(string path) => Files[path];
    public void WriteUserFile(string path, string content) => Files[path] = content;
}

public class HardenedModeTests(ServiceFixture service) : IClassFixture<ServiceFixture>
{
    [Fact]
    public void The_vault_and_session_live_in_the_service_folders()
    {
        service.Run(["status"]).AssertOk();

        Assert.True(File.Exists(Path.Combine(service.UserData, "vault.json")));
        var sessions = Directory.EnumerateFiles(service.Settings.UserRuntimeDir(ServiceFixture.Uid()), "session.bin", SearchOption.AllDirectories);
        Assert.Single(sessions);
    }

    [Fact]
    public void Run_starts_the_program_as_the_user_in_their_folder_and_masks_the_secret()
    {
        service.Run(["set", "api-token", "--generate"]).AssertOk();
        var work = Directory.CreateDirectory(Path.Combine(service.Root, "work")).FullName;

        var result = service.Run(["run", "-e", "TOKEN=api-token", "--", "sh", "-c", "echo \"t=$TOKEN\"; pwd; id -u"], cwd: work).AssertOk();

        Assert.Contains("t=[unspoken:api-token]", result.Stdout, StringComparison.Ordinal);
        Assert.Contains(work, result.Stdout, StringComparison.Ordinal);
        Assert.Contains(ServiceFixture.Uid().ToString(System.Globalization.CultureInfo.InvariantCulture), result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Piped_input_reaches_the_program()
    {
        var result = service.Run(["run", "--", "cat"], stdin: "hello through the service\n").AssertOk();

        Assert.Contains("hello through the service", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Exit_codes_come_back()
    {
        Assert.Equal(7, service.Run(["run", "--", "sh", "-c", "exit 7"]).Code);
    }

    [Fact]
    public void Loosening_still_needs_a_human_at_a_terminal()
    {
        service.Run(["set", "keep-me", "--generate"]).AssertOk();

        var result = service.Run(["rm", "keep-me"]);

        Assert.NotEqual(0, result.Code);
        Assert.Contains("interactive terminal", result.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void A_typed_password_works_through_the_relayed_terminal()
    {
        service.Run(["set", "remove-me", "--generate"]).AssertOk();
        var local = new FakeLocal();

        var result = service.Run(["rm", "remove-me"], stdin: TestHome.Password + "\n", tty: true, local: local);

        Assert.True(result.Code == 0, result.Stderr);
        Assert.DoesNotContain(TestHome.Password, result.Stdout + result.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("remove-me", service.Run(["list"]).Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void A_wrong_password_is_refused()
    {
        service.Run(["set", "guarded", "--generate"]).AssertOk();

        var result = service.Run(["rm", "guarded"], stdin: "not the password at all\n", tty: true);

        Assert.NotEqual(0, result.Code);
        Assert.Contains("guarded", service.Run(["list"]).Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void The_client_cannot_choose_the_vault_folder()
    {
        var elsewhere = Path.Combine(service.Root, "elsewhere");

        service.Run(["list"], env: new Dictionary<string, string> { ["UNSPOKEN_HOME"] = elsewhere, ["XDG_RUNTIME_DIR"] = elsewhere }).AssertOk();

        Assert.False(Directory.Exists(elsewhere));
    }

    [Fact]
    public void The_agent_name_is_passed_through()
    {
        service.Run(["set", "dev-only", "--generate", "--tag", "dev"]).AssertOk();

        var list = service.Run(["list", "--json"], env: new Dictionary<string, string> { ["UNSPOKEN_AGENT"] = "some-agent" }).AssertOk();

        Assert.Contains("dev-only", list.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("__serve")]
    [InlineData("service")]
    [InlineData("__clipclear")]
    public void Internal_commands_are_refused_inside_the_service(string command)
    {
        var result = service.Run([command, "daemon"]);

        Assert.Equal((int)ExitCode.Usage, result.Code);
        Assert.Contains("can't run inside", result.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void Import_reads_the_users_file_through_the_client()
    {
        var local = new FakeLocal();
        var envFile = Path.Combine(service.Root, "app.env");
        local.Files[envFile] = "IMPORTED_KEY=value-from-the-users-file\n";

        service.Run(["import", "app.env"], local: local).AssertOk();

        Assert.Contains("IMPORTED_KEY", service.Run(["list"]).Stdout, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Approval_popups_are_opened_by_the_client()
    {
        service.Run(["set", "prod-key", "--generate", "--sensitive"]).AssertOk();
        service.Run(["config", "set", "approval-popup", "on"]).AssertOk();
        var local = new FakeLocal();

        var result = service.Run(["run", "-e", "K=prod-key", "--", "true"], local: local);

        Assert.Equal((int)ExitCode.ApprovalRequired, result.Code);
        Assert.Contains(local.Calls, c => c.StartsWith("window approve ", StringComparison.Ordinal));
    }

    [Fact]
    public void The_mcp_server_runs_in_the_service_and_its_children_run_as_the_user()
    {
        service.Run(["set", "mcp-token", "--generate"]).AssertOk();
        var requests = string.Join("\n",
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}""",
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unspoken_run","arguments":{"command":"sh","args":["-c","echo v=$T"],"env":{"T":"mcp-token"}}}}""") + "\n";

        var result = service.Run(["mcp", "--agent", "tester", "--no-gateway"], stdin: requests).AssertOk();

        Assert.Contains("unspoken_run", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("v=[unspoken:mcp-token]", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_with_a_terminal_goes_through_script_on_the_client()
    {
        service.Run(["set", "tty-token", "--generate"]).AssertOk();
        var local = new FakeLocal();

        var result = service.Run(["run", "--tty", "-e", "T=tty-token", "--", "sh", "-c", "echo tty=$T"], tty: true, local: local);

        Assert.True(result.Code == 0, result.Stderr);
        Assert.Contains("tty=[unspoken:tty-token]", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Making_sessions_longer_needs_the_human_but_shorter_does_not()
    {
        service.Run(["config", "set", "session", "1h"]).AssertOk();

        var longer = service.Run(["config", "set", "session", "3d"], tty: true, stdin: "wrong password here\n");

        Assert.NotEqual(0, longer.Code);
        Assert.Contains("needs your master password", longer.Stderr, StringComparison.Ordinal);
        service.Run(["config", "set", "session", "3d"], tty: true, stdin: TestHome.Password + "\n").AssertOk();
        service.Run(["config", "set", "session", "8h"]).AssertOk();
    }

    [Fact]
    public void Status_says_when_hardened_mode_cannot_protect_the_user()
    {
        var local = new FakeLocal { SudoRules = "User x may run the following commands:\n    (ALL) NOPASSWD: ALL\n" };

        var result = service.Run(["status"], local: local);

        Assert.Contains("NOT effective", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("passwordless sudo", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Shared_folder_teams_are_refused_with_a_clear_message()
    {
        var result = service.Run(["team", "create", "acme", Path.Combine(service.Root, "shared")]);

        Assert.NotEqual(0, result.Code);
        Assert.Contains("hardened mode", result.Stderr, StringComparison.Ordinal);
    }
}

public class HardenedModeUnitTests
{
    [Fact]
    public void The_unit_runs_as_the_service_account_without_access_to_home()
    {
        var unit = ServiceCommands.RenderUnit("/usr/local/lib/unspoken/unspoken", "unspoken");

        Assert.Contains("User=unspoken", unit, StringComparison.Ordinal);
        Assert.Contains("ExecStart=/usr/local/lib/unspoken/unspoken service daemon", unit, StringComparison.Ordinal);
        Assert.Contains("ProtectHome=yes", unit, StringComparison.Ordinal);
        Assert.Contains("NoNewPrivileges=yes", unit, StringComparison.Ordinal);
        Assert.Contains("CapabilityBoundingSet=\n", unit, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(new[] { "help" }, true)]
    [InlineData(new[] { "service", "install" }, true)]
    [InlineData(new[] { "mcp", "install", "vscode" }, true)]
    [InlineData(new[] { "mcp" }, false)]
    [InlineData(new[] { "unlock" }, false)]
    [InlineData(new[] { "run", "--", "x" }, false)]
    public void Only_vault_free_commands_run_locally(string[] args, bool local)
    {
        Assert.Equal(local, HardenedClient.RunsLocally(args));
    }

    [Theory]
    [InlineData("vault.json", true)]
    [InlineData("teams/acme/key.bin", true)]
    [InlineData("../../etc/passwd", false)]
    [InlineData("/etc/passwd", false)]
    [InlineData("a/./b", false)]
    [InlineData("a//b", false)]
    [InlineData("", false)]
    [InlineData("a\\b", false)]
    [InlineData("a/b/c/d/e/f/g", false)]
    public void Migration_only_writes_plain_relative_paths(string path, bool ok)
    {
        Assert.Equal(ok, Migration.IsSafeRelativePath(path));
    }

    [Fact]
    public void Root_equivalent_groups_are_flagged()
    {
        var risky = RootEquivalence.RiskyGroups(["srv", "wheel", "docker", "libvirt", "docker", "vboxusers", "disk"]);

        Assert.Equal(["docker", "libvirt", "disk"], risky);
        Assert.Empty(RootEquivalence.RiskyGroups(["srv", "wheel", "audio", "kvm"]));
        Assert.Contains("gpasswd -d srv", RootEquivalence.Explain("srv", ["docker group"]), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("User srv may run the following commands:\n    (ALL) NOPASSWD: ALL\n", "NOPASSWD: ALL")]
    [InlineData("User srv may run:\n    (ALL : ALL) ALL\n", null)]
    [InlineData("User srv may run:\n    (root) NOPASSWD: /usr/bin/systemctl restart nginx\n", "some commands")]
    public void Passwordless_sudo_is_flagged(string output, string? expected)
    {
        var risks = RootEquivalence.SudoRisks(output);

        if (expected is null)
        {
            Assert.Empty(risks);
        }
        else
        {
            Assert.Contains(expected, Assert.Single(risks), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Keys_are_decoded_from_raw_terminal_bytes()
    {
        var input = new InputBuffer();
        input.Add("a\r\u007f\u001b"u8);
        input.Complete();

        Assert.Equal(ConsoleKey.A, RemoteHost.DecodeKey(input.ReadByte(), input).Key);
        Assert.Equal(ConsoleKey.Enter, RemoteHost.DecodeKey(input.ReadByte(), input).Key);
        Assert.Equal(ConsoleKey.Backspace, RemoteHost.DecodeKey(input.ReadByte(), input).Key);
        Assert.Equal(ConsoleKey.Escape, RemoteHost.DecodeKey(input.ReadByte(), input).Key);
    }
}

public class PasswordThrottleTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void Guess(TestHome home, Clock clock, bool right)
    {
        using var attempt = PasswordThrottle.Begin(home.Paths, enabled: true, clock);
        if (right)
        {
            attempt.Succeeded();
        }
        else
        {
            attempt.Failed();
        }
    }

    [Fact]
    public void Five_guesses_are_free_then_the_wait_doubles_up_to_fifteen_minutes()
    {
        Assert.Equal(TimeSpan.Zero, PasswordThrottle.DelayAfter(4));
        Assert.Equal(TimeSpan.FromSeconds(2), PasswordThrottle.DelayAfter(5));
        Assert.Equal(TimeSpan.FromSeconds(4), PasswordThrottle.DelayAfter(6));
        Assert.Equal(TimeSpan.FromMinutes(15), PasswordThrottle.DelayAfter(40));
    }

    [Fact]
    public void A_successful_unlock_reports_guessing_but_not_a_typo()
    {
        using var home = new TestHome();
        home.CreateVault();
        var clock = new Clock(DateTimeOffset.UnixEpoch.AddDays(20000));
        var warnings = new List<string>();
        PasswordThrottle.Warn = warnings.Add;
        try
        {
            Guess(home, clock, right: false);
            Guess(home, clock, right: true);
            Assert.Empty(warnings);

            for (var i = 0; i < PasswordThrottle.ReportFrom; i++)
            {
                Guess(home, clock, right: false);
            }

            Guess(home, clock, right: true);
            Assert.Contains("3 wrong master passwords", Assert.Single(warnings));
        }
        finally
        {
            PasswordThrottle.Warn = null;
        }
    }

    [Fact]
    public void Wrong_guesses_lock_out_until_the_wait_is_over_and_success_resets()
    {
        using var home = new TestHome();
        home.CreateVault();
        var clock = new Clock(DateTimeOffset.UnixEpoch.AddDays(20000));
        for (var i = 0; i < PasswordThrottle.FreeAttempts; i++)
        {
            Guess(home, clock, right: false);
        }

        var locked = Assert.Throws<UnspokenException>(() => Guess(home, clock, right: true));
        Assert.Equal(ExitCode.Locked, locked.Code);
        Assert.Contains("Try again in 2s", locked.Message, StringComparison.Ordinal);

        clock.Now = clock.Now.AddSeconds(3);
        Guess(home, clock, right: true);
        for (var i = 0; i < PasswordThrottle.FreeAttempts; i++)
        {
            Guess(home, clock, right: false); // counter was reset: five free again
        }
    }

    [Fact]
    public void A_damaged_counter_fails_towards_waiting()
    {
        using var home = new TestHome();
        home.CreateVault();
        File.WriteAllText(Path.Combine(home.Paths.DataDir, "attempts.json"), "{not json");
        var clock = new Clock(DateTimeOffset.UtcNow);

        Assert.Throws<UnspokenException>(() => Guess(home, clock, right: true));
    }

    [Fact]
    public void Off_by_default_so_portable_mode_is_unchanged()
    {
        Assert.False(PasswordThrottle.Enabled);
    }
}
