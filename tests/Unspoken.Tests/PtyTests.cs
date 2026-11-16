using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

public class PtyTests
{
    private const string Secret = "pty-secret-value-123";
    private static readonly KeyValuePair<string, string>[] Redactions = [new("x", Secret)];

    [Fact]
    public async Task Output_from_a_pseudo_terminal_is_redacted()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var output = new StringWriter();
        var result = await PtyRunner.RunAsync("cmd", ["/c", "echo %X%"], new Dictionary<string, string> { ["X"] = Secret }, Redactions,
            output, input: null, timeout: TimeSpan.FromSeconds(30));

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("[unspoken:x]", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_interactive_offline_session_keeps_redaction_and_has_no_network()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var server = new SandboxTests.LocalServer();
        var env = new Dictionary<string, string> { ["X"] = Secret };
        var output = new StringWriter();
        var echo = await PtyRunner.RunAsync("cmd", ["/c", "echo %X%"], env, Redactions, output, input: null, timeout: TimeSpan.FromSeconds(30),
            offline: true);
        Assert.Equal(0, echo.ExitCode);
        Assert.Contains("[unspoken:x]", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, output.ToString(), StringComparison.Ordinal);

        var curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        var url = $"http://127.0.0.1:{server.Port}/";
        var open = await PtyRunner.RunAsync(curl, ["-s", url], env, Redactions, TextWriter.Null, input: null, timeout: TimeSpan.FromSeconds(30));
        Assert.Equal(0, open.ExitCode);
        var offline = await PtyRunner.RunAsync(curl, ["-s", "--max-time", "10", url], env, Redactions, TextWriter.Null, input: null,
            timeout: TimeSpan.FromSeconds(30), offline: true);
        Assert.Contains(offline.ExitCode, new[] { 7, 28 });
    }

    [Fact]
    public async Task Keystrokes_reach_an_interactive_program_and_its_exit_code_comes_back()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var output = new StringWriter();
        using var input = new MemoryStream("5\r"u8.ToArray());
        var result = await PtyRunner.RunAsync("powershell", ["-NoLogo", "-NoProfile", "-Command", "Write-Output $env:X; exit [int][Console]::ReadLine()"],
            new Dictionary<string, string> { ["X"] = Secret }, Redactions, output, input, timeout: TimeSpan.FromSeconds(60));

        Assert.True(result.ExitCode == 5, $"exit {result.ExitCode}, timed out {result.TimedOut}, output: {output.ToString().Replace("\x1b", "<ESC>", StringComparison.Ordinal)}");
        Assert.False(result.TimedOut);
        Assert.Contains("[unspoken:x]", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_timeout_kills_the_whole_tree()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var started = DateTime.UtcNow;
        var result = await PtyRunner.RunAsync("cmd", ["/c", "ping -n 60 127.0.0.1 >nul"], new Dictionary<string, string>(), [],
            new StringWriter(), input: null, timeout: TimeSpan.FromSeconds(1));

        Assert.True(result.TimedOut);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(20));
    }

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("two words", "\"two words\"")]
    [InlineData("", "\"\"")]
    [InlineData("say \"hi\"", "\"say \\\"hi\\\"\"")]
    [InlineData(@"C:\dir with space\", "\"C:\\dir with space\\\\\"")]
    [InlineData(@"a\\b", @"a\\b")]
    public void Windows_arguments_are_quoted_like_the_C_runtime_parses_them(string arg, string expected) =>
        Assert.Equal(expected, PtyRunner.Quote(arg));

    [Fact]
    public async Task Started_hook_sees_the_child()
    {
        var seen = 0;
        var (cmd, args) = OperatingSystem.IsWindows() ? ("cmd", new[] { "/c", "exit 0" }) : ("sh", new[] { "-c", "exit 0" });
        await SecretRunner.RunAsync(cmd, args, new Dictionary<string, string>(), [], TextWriter.Null, TextWriter.Null,
            new RunOptions { InheritStdin = false, Started = p => { seen = p.Id; ChildJob.Assign(p); } });

        Assert.NotEqual(0, seen);
    }
}
