using System.Diagnostics;

namespace Unspoken.Core;

public sealed class RunOptions
{
    /// <summary>False for MCP: the server's stdin is the protocol channel, so children get an empty, closed stdin.</summary>
    public bool InheritStdin { get; init; } = true;

    public string? WorkingDirectory { get; init; }

    public TimeSpan? Timeout { get; init; }

    /// <summary>Called right after the child starts (e.g. to put it in a job object that dies with Unspoken).</summary>
    public Action<Process>? Started { get; init; }
}

public sealed record RunResult(int ExitCode, bool TimedOut);

/// <summary>
/// Starts a child process with secrets in its environment (never on its command line), and pipes its
/// stdout/stderr through <see cref="StreamRedactor"/> so the calling agent never sees secret values.
/// </summary>
public static class SecretRunner
{
    public static async Task<RunResult> RunAsync(
        string command,
        IReadOnlyList<string> arguments,
        IReadOnlyDictionary<string, string> environment,
        IEnumerable<KeyValuePair<string, string>> redactSecrets,
        TextWriter stdout,
        TextWriter stderr,
        RunOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new RunOptions();
        if (options.WorkingDirectory is { } cwd && !Directory.Exists(cwd))
        {
            throw new UnspokenException($"Working directory not found: {cwd}", ExitCode.NotFound);
        }

        var psi = new ProcessStartInfo
        {
            FileName = ResolveExecutable(command),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = !options.InheritStdin,
            WorkingDirectory = options.WorkingDirectory ?? "",
        };

        foreach (var arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (name, value) in environment)
        {
            psi.Environment[name] = value;
        }

        var secrets = redactSecrets.ToList();
        using var process = new Process { StartInfo = psi };
        try
        {
            process.Start();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new UnspokenException($"Could not start '{command}'. Is it installed and on PATH?", ExitCode.NotFound);
        }

        options.Started?.Invoke(process);

        if (!options.InheritStdin)
        {
            process.StandardInput.Close();
        }

        // Pumps are not cancelled: after a kill the pipes close and the pumps drain what's left.
        var outPump = PumpAsync(process.StandardOutput, new StreamRedactor(stdout, secrets));
        var errPump = PumpAsync(process.StandardError, new StreamRedactor(stderr, secrets));

        using var timeout = options.Timeout is { } t ? new CancellationTokenSource(t) : new CancellationTokenSource();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        var timedOut = false;
        try
        {
            await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            timedOut = timeout.IsCancellationRequested;
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // Already exited.
            }

            await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            if (!timedOut)
            {
                throw;
            }
        }

        await Task.WhenAll(outPump, errPump).ConfigureAwait(false);
        return new RunResult(process.ExitCode, timedOut);
    }

    private static async Task PumpAsync(StreamReader reader, StreamRedactor redactor)
    {
        var buffer = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false)) > 0)
        {
            redactor.Write(buffer.AsSpan(0, read));
        }

        redactor.Flush();
    }

    /// <summary>On Windows, find 'npm' as npm.cmd etc. via PATHEXT (Process.Start only appends .exe).</summary>
    public static string ResolveExecutable(string command)
    {
        if (!OperatingSystem.IsWindows() || Path.IsPathRooted(command) || command.Contains(Path.DirectorySeparatorChar)
            || command.Contains(Path.AltDirectorySeparatorChar))
        {
            return command;
        }

        var extensions = Path.HasExtension(command)
            ? [""]
            : (Environment.GetEnvironmentVariable("PATHEXT") ?? ".COM;.EXE;.BAT;.CMD")
                .Split(';', StringSplitOptions.RemoveEmptyEntries);

        var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        foreach (var dir in dirs)
        {
            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(dir.Trim('"'), command + ext);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return command;
    }
}
