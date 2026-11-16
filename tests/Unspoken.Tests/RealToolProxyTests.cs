using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>
/// Real tools through the sandbox proxy, over the internet. Opt-in: set UNSPOKEN_NETWORK_TESTS=1 (skipped otherwise, and
/// for tools that aren't installed).
/// </summary>
public class RealToolProxyTests
{
    private static readonly bool Enabled = Environment.GetEnvironmentVariable("UNSPOKEN_NETWORK_TESTS") == "1";

    public static TheoryData<string, string[], string[]> Tools() => new()
    {
        { "git", ["ls-remote", "https://github.com/git/git", "HEAD"], ["github.com"] },
        { OperatingSystem.IsWindows() ? "npm.cmd" : "npm", ["view", "left-pad", "version"], ["registry.npmjs.org"] },
        { OperatingSystem.IsWindows() ? "python" : "python3", ["-m", "pip", "index", "versions", "six", "--retries", "0"], ["pypi.org", "files.pythonhosted.org"] },
        { "node", ["-e", "fetch('https://registry.npmjs.org/left-pad').then(r=>{console.log('status',r.status);process.exit(r.ok?0:1)}).catch(()=>process.exit(1))"], ["registry.npmjs.org"] },
        { "curl", ["-sSf", "-o", OperatingSystem.IsWindows() ? "NUL" : "/dev/null", "https://api.github.com/zen"], ["api.github.com"] },
    };

    [Theory]
    [MemberData(nameof(Tools))]
    public async Task Bound_hosts_work_and_unbound_ones_are_blocked(string tool, string[] args, string[] hosts)
    {
        if (!Enabled || !OnPath(tool))
        {
            return;
        }

        async Task<(int Exit, string Errors)> Run(IReadOnlyList<string> allowed)
        {
            var prepared = new PreparedRun(new Dictionary<string, string> { ["TOKEN"] = "dummy-network-test-token" }, [], ["token"],
                AllowedHosts: allowed);
            var stderr = new StringWriter();
            var result = await Sandbox.RunAsync(SandboxMode.Proxy, tool, args, prepared, TextWriter.Null, stderr,
                new RunOptions { InheritStdin = false, Timeout = TimeSpan.FromSeconds(120) });
            return (result.ExitCode, stderr.ToString());
        }

        var bound = await Run(hosts);
        Assert.True(bound.Exit == 0, $"{tool} with {string.Join(", ", hosts)} bound: exit {bound.Exit}\n{bound.Errors}");

        var unbound = await Run([]);
        Assert.NotEqual(0, unbound.Exit);
        Assert.Contains("unspoken: blocked a connection to", unbound.Errors, StringComparison.Ordinal);
    }

    private static bool OnPath(string tool) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator)
        .Any(dir => File.Exists(Path.Combine(dir, tool)) || (OperatingSystem.IsWindows() && File.Exists(Path.Combine(dir, tool + ".exe"))));
}
