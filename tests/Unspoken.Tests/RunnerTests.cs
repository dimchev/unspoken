using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

public class RunnerTests
{
    private const string Value = "s3cr3t-token-777";

    [Fact]
    public async Task Child_sees_the_secret_but_its_output_is_redacted()
    {
        var (cmd, args) = OperatingSystem.IsWindows()
            ? ("cmd", new List<string> { "/c", "echo %MY_TOKEN% & echo %MY_TOKEN% 1>&2" })
            : ("sh", new List<string> { "-c", "echo \"$MY_TOKEN\"; echo \"$MY_TOKEN\" >&2" });

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var code = await SecretRunner.RunAsync(cmd, args,
            new Dictionary<string, string> { ["MY_TOKEN"] = Value },
            [new("token", Value)], stdout, stderr);

        Assert.Equal(0, code.ExitCode);
        Assert.Contains("[unspoken:token]", stdout.ToString(), StringComparison.Ordinal);
        Assert.Contains("[unspoken:token]", stderr.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Value, stdout.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Value, stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Child_exit_code_is_passed_through()
    {
        var (cmd, args) = OperatingSystem.IsWindows()
            ? ("cmd", new List<string> { "/c", "exit 7" })
            : ("sh", new List<string> { "-c", "exit 7" });

        var code = await SecretRunner.RunAsync(cmd, args, new Dictionary<string, string>(), [], TextWriter.Null, TextWriter.Null);

        Assert.Equal(7, code.ExitCode);
    }

    [Fact]
    public async Task Missing_command_is_reported_as_not_found()
    {
        var ex = await Assert.ThrowsAsync<UnspokenException>(() => SecretRunner.RunAsync(
            "definitely-not-a-real-command-xyz", [], new Dictionary<string, string>(), [], TextWriter.Null, TextWriter.Null));
        Assert.Equal(ExitCode.NotFound, ex.Code);
    }

    [Fact]
    public async Task Hung_commands_are_killed_at_the_timeout()
    {
        var (cmd, args) = OperatingSystem.IsWindows()
            ? ("powershell", new List<string> { "-NoProfile", "-Command", "Start-Sleep -Seconds 30" })
            : ("sh", new List<string> { "-c", "sleep 30" });

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = await SecretRunner.RunAsync(cmd, args, new Dictionary<string, string>(), [], TextWriter.Null, TextWriter.Null,
            new RunOptions { Timeout = TimeSpan.FromSeconds(2) });

        Assert.True(result.TimedOut);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20));
    }

    [Fact]
    public async Task Children_get_a_closed_stdin_when_not_inheriting()
    {
        // 'findstr' / 'cat' read stdin until EOF: with a closed stdin they must return immediately.
        var (cmd, args) = OperatingSystem.IsWindows()
            ? ("findstr", new List<string> { "x" })
            : ("cat", new List<string>());

        var result = await SecretRunner.RunAsync(cmd, args, new Dictionary<string, string>(), [], TextWriter.Null, TextWriter.Null,
            new RunOptions { InheritStdin = false, Timeout = TimeSpan.FromSeconds(10) });

        Assert.False(result.TimedOut);
    }

    [Fact]
    public void Tail_buffer_keeps_the_end_and_says_so()
    {
        var buffer = new TailBuffer(10);
        buffer.Write("0123456789ABCDEF");

        Assert.True(buffer.Truncated);
        Assert.EndsWith("6789ABCDEF", buffer.ToString(), StringComparison.Ordinal);
        Assert.Contains("6 earlier characters truncated", buffer.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_commands_resolve_through_pathext()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.EndsWith("cmd.exe", SecretRunner.ResolveExecutable("cmd"), StringComparison.OrdinalIgnoreCase);
    }
}

public class CliParsingTests
{
    [Fact]
    public void Run_stops_option_parsing_at_the_child_command()
    {
        var a = ParsedArgs.Parse(["-e", "A=b", "--tag", "prod", "node", "app.js", "-e", "x"], ["--env", "--tag"], [],
            restStartsAtFirstPositional: true);

        Assert.Equal(["A=b"], a.GetAll("--env"));
        Assert.Equal(["prod"], a.GetAll("--tag"));
        Assert.Equal(["node", "app.js", "-e", "x"], a.Rest);
    }

    [Fact]
    public void Double_dash_separates_child_command()
    {
        var a = ParsedArgs.Parse(["--env=A", "--", "--weird-child-arg"], ["--env"], [], restStartsAtFirstPositional: true);
        Assert.Equal(["A"], a.GetAll("--env"));
        Assert.Equal(["--weird-child-arg"], a.Rest);
    }

    [Fact]
    public void Unknown_options_are_usage_errors()
    {
        var ex = Assert.Throws<UnspokenException>(() => ParsedArgs.Parse(["--value", "x"], [], []));
        Assert.Equal(ExitCode.Usage, ex.Code);
    }

    [Theory]
    [InlineData("30m", 30)]
    [InlineData("8h", 480)]
    [InlineData("1d", 1440)]
    [InlineData("45", 45)]
    [InlineData("120s", 2)]
    public void Durations_parse(string text, int minutes) =>
        Assert.Equal(TimeSpan.FromMinutes(minutes), Duration.Parse(text));

    [Theory]
    [InlineData("8d")]
    [InlineData("abc")]
    [InlineData("0h")]
    public void Bad_durations_are_rejected(string text) =>
        Assert.Throws<UnspokenException>(() => Duration.Parse(text));

    [Fact]
    public void Dotenv_parsing_handles_quotes_comments_and_export()
    {
        var parsed = DotEnv.Parse(
        [
            "# comment",
            "",
            "export API_KEY=\"abc 123\"",
            "DB_URL='postgres://u:p@h/db'",
            "PLAIN=value=with=equals",
            "garbage line",
        ]).ToList();

        Assert.Equal(
        [
            ("API_KEY", "abc 123"),
            ("DB_URL", "postgres://u:p@h/db"),
            ("PLAIN", "value=with=equals"),
        ], parsed);
    }
}
