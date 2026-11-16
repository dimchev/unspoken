using System.Diagnostics;

namespace Unspoken.Core;

/// <summary>Runs small helper tools (security, fido2-*, az). Secrets are only ever passed on stdin, never as arguments.</summary>
public static class ToolRunner
{
    public sealed record Result(int ExitCode, string StdOut, string StdErr);

    public static Result Run(string tool, IEnumerable<string> args, string? stdin = null, TimeSpan? timeout = null,
        bool inheritStdErr = false, IReadOnlyDictionary<string, string>? env = null)
    {
        var psi = new ProcessStartInfo(SecretRunner.ResolveExecutable(tool))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = !inheritStdErr,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (key, value) in env ?? new Dictionary<string, string>())
        {
            psi.Environment[key] = value;
        }

        Process process;
        try
        {
            process = Process.Start(psi) ?? throw new UnspokenException($"Could not start {tool}.");
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new UnspokenException($"'{tool}' not found.", ExitCode.NotFound);
        }

        using (process)
        {
            if (stdin is not null)
            {
                process.StandardInput.Write(stdin);
            }

            process.StandardInput.Close();
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = inheritStdErr ? Task.FromResult("") : process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout ?? TimeSpan.FromSeconds(60)))
            {
                process.Kill(entireProcessTree: true);
                throw new UnspokenException($"Timed out waiting for {tool}.");
            }

            return new Result(process.ExitCode, stdout.Result, stderr.Result);
        }
    }
}

/// <summary>
/// macOS login Keychain via the system 'security' tool. The value is written through 'security -i' on stdin,
/// so it never appears in a process list.
/// </summary>
internal static class MacKeychain
{
    private const string Service = "unspoken-session";

    public static bool TryWrite(string account, string value)
    {
        try
        {
            ToolRunner.Run("/usr/bin/security", ["-i"],
                $"add-generic-password -U -a {account} -s {Service} -l \"Unspoken session\" -w {value}\n", TimeSpan.FromSeconds(15));

            // 'security -i' doesn't report failures in its exit code: read back to be sure.
            return TryRead(account) == value;
        }
        catch (UnspokenException)
        {
            return false;
        }
    }

    public static string? TryRead(string account)
    {
        try
        {
            var result = ToolRunner.Run("/usr/bin/security", ["find-generic-password", "-a", account, "-s", Service, "-w"],
                timeout: TimeSpan.FromSeconds(15));
            var value = result.StdOut.Trim();
            return result.ExitCode == 0 && value.Length > 0 ? value : null;
        }
        catch (UnspokenException)
        {
            return null;
        }
    }

    public static void Delete(string account)
    {
        try
        {
            ToolRunner.Run("/usr/bin/security", ["delete-generic-password", "-a", account, "-s", Service], timeout: TimeSpan.FromSeconds(15));
        }
        catch (UnspokenException)
        {
            // Nothing stored.
        }
    }
}
