using System.Diagnostics;

namespace Unspoken.Core;

/// <summary>How a child's stdin is connected.</summary>
public enum ChildStdin
{
    /// <summary>The child shares Unspoken's stdin (the terminal or a pipe).</summary>
    Inherit,

    /// <summary>Unspoken writes the child's stdin through <see cref="IChildProcess.Input"/>.</summary>
    Pipe,

    /// <summary>Empty and closed (MCP: our stdin is the protocol channel).</summary>
    Closed,
}

/// <summary>A program to start for the user: secrets travel in <see cref="Environment"/>, never in arguments.</summary>
public sealed record ChildSpec(string File, IReadOnlyList<string> Arguments, IReadOnlyDictionary<string, string> Environment)
{
    public string? WorkingDirectory { get; init; }

    public ChildStdin Stdin { get; init; } = ChildStdin.Pipe;

    /// <summary>False: the child writes straight to Unspoken's stderr (e.g. fido2 prompts).</summary>
    public bool RedirectStderr { get; init; } = true;
}

/// <summary>A started child process, local or (in hardened mode) started by the client on the user's behalf.</summary>
public interface IChildProcess : IDisposable
{
    int Id { get; }

    /// <summary>Null unless <see cref="ChildSpec.Stdin"/> is <see cref="ChildStdin.Pipe"/>.</summary>
    Stream? Input { get; }

    Stream Output { get; }

    /// <summary>Null when <see cref="ChildSpec.RedirectStderr"/> is false.</summary>
    Stream? Error { get; }

    bool HasExited { get; }

    int ExitCode { get; }

    Task WaitForExitAsync(CancellationToken cancellationToken = default);

    bool WaitForExit(TimeSpan timeout);

    void Kill();

    /// <summary>The local process, when there is one (Windows job objects need it).</summary>
    Process? Process { get; }
}

/// <summary>
/// Every program Unspoken starts for the user goes through <see cref="Start"/>. Normally a local process; in hardened
/// mode the service asks the user's own client to start it, so it runs as the user, not as the service account.
/// </summary>
public static class ChildProcesses
{
    public static Func<ChildSpec, IChildProcess> Start { get; set; } = LocalChildProcess.Start;
}

public sealed class LocalChildProcess : IChildProcess
{
    private readonly Process _process;

    private LocalChildProcess(Process process, ChildSpec spec)
    {
        _process = process;
        Input = spec.Stdin == ChildStdin.Pipe ? process.StandardInput.BaseStream : null;
        Output = process.StandardOutput.BaseStream;
        Error = spec.RedirectStderr ? process.StandardError.BaseStream : null;
    }

    public static IChildProcess Start(ChildSpec spec)
    {
        if (spec.WorkingDirectory is { } cwd && !Directory.Exists(cwd))
        {
            throw new UnspokenException($"Working directory not found: {cwd}", Unspoken.Core.ExitCode.NotFound);
        }

        var psi = new ProcessStartInfo
        {
            FileName = SecretRunner.ResolveExecutable(spec.File),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = spec.RedirectStderr,
            RedirectStandardInput = spec.Stdin != ChildStdin.Inherit,
            WorkingDirectory = spec.WorkingDirectory ?? "",
        };

        foreach (var arg in spec.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (name, value) in spec.Environment)
        {
            psi.Environment[name] = value;
        }

        var process = new Process { StartInfo = psi };
        try
        {
            process.Start();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            process.Dispose();
            throw new UnspokenException($"Could not start '{spec.File}'. Is it installed and on PATH?", Unspoken.Core.ExitCode.NotFound);
        }

        if (spec.Stdin == ChildStdin.Closed)
        {
            process.StandardInput.Close();
        }

        return new LocalChildProcess(process, spec);
    }

    public int Id => _process.Id;

    public Stream? Input { get; }

    public Stream Output { get; }

    public Stream? Error { get; }

    public bool HasExited
    {
        get
        {
            try
            {
                return _process.HasExited;
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }

    public int ExitCode => _process.ExitCode;

    public Process? Process => _process;

    public Task WaitForExitAsync(CancellationToken cancellationToken = default) => _process.WaitForExitAsync(cancellationToken);

    public bool WaitForExit(TimeSpan timeout) => _process.WaitForExit(timeout);

    public void Kill()
    {
        try
        {
            _process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // Already exited.
        }
    }

    public void Dispose() => _process.Dispose();
}
