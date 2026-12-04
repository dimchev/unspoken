using System.Diagnostics;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>How the user's terminal should treat input (hardened mode switches the client's terminal).</summary>
internal enum TerminalMode
{
    /// <summary>Normal: line editing and echo.</summary>
    Line,

    /// <summary>Line editing, no echo (passwords, pasted secrets).</summary>
    Hidden,

    /// <summary>Single keys, no echo (approval and peek windows).</summary>
    Key,

    /// <summary>Everything passed through (run --tty).</summary>
    Raw,
}

/// <summary>
/// Everything Unspoken does in the user's own session: terminal I/O, windows, clipboard, security-key tools, browser,
/// user files. Portable mode does it right here (<see cref="LocalHost"/>). In hardened mode the command runs inside the
/// Unspoken service under its own OS account, and these calls go back to the user's client
/// (<see cref="Service.RemoteHost"/>), which does them as the user.
/// </summary>
internal interface IHost
{
    bool IsRemote { get; }

    bool StdinIsTerminal { get; }

    bool StdoutIsTerminal { get; }

    /// <summary>The user's working directory.</summary>
    string CurrentDirectory { get; }

    /// <summary>The process whose ancestors attestation checks (portable: this process).</summary>
    int CallerProcessId { get; }

    Stream OpenStdin();

    Stream OpenStdout();

    ConsoleKeyInfo ReadKey();

    bool KeyAvailable { get; }

    string? ReadLine();

    /// <summary>Hidden line input in one go, or null when the caller should read key by key (portable mode).</summary>
    char[]? ReadHiddenLine(int maxLength);

    void SetMode(TerminalMode mode);

    void SetTitle(string title);

    void Clear();

    (int Width, int Height) WindowSize { get; }

    bool OpenWindow(string[] unspokenArgs);

    void CopyToClipboard(string value, int seconds);

    void OpenBrowser(string url);

    bool HasTool(string tool);

    /// <summary>The user's own 'sudo -n -l' output (null if sudo wants a password or isn't there). Never prompts.</summary>
    string? ListSudoRules();

    /// <summary>Runs a helper tool (fido2-*) as the user; stderr goes to the user's terminal. Returns stdout.</summary>
    string RunTool(string tool, string[] args, string stdin);

    bool UserFileExists(string path);

    string ReadUserFile(string path);

    void WriteUserFile(string path, string content);
}

internal static class Host
{
    public static IHost Current { get; set; } = new LocalHost();
}

internal sealed class LocalHost : IHost
{
    public bool IsRemote => false;

    public bool StdinIsTerminal => !Console.IsInputRedirected;

    public bool StdoutIsTerminal => !Console.IsOutputRedirected;

    public string CurrentDirectory => Environment.CurrentDirectory;

    public int CallerProcessId => Environment.ProcessId;

    public Stream OpenStdin() => Console.OpenStandardInput();

    public Stream OpenStdout() => Console.OpenStandardOutput();

    public ConsoleKeyInfo ReadKey() => Console.ReadKey(intercept: true);

    public bool KeyAvailable => Console.KeyAvailable;

    public string? ReadLine() => Console.ReadLine();

    public char[]? ReadHiddenLine(int maxLength) => null;

    public void SetMode(TerminalMode mode)
    {
        // Portable mode reads keys with Console.ReadKey, which handles echo itself; run --tty sets raw mode on its own.
    }

    public void SetTitle(string title)
    {
        try
        {
            Console.Title = title;
        }
        catch (Exception ex) when (ex is IOException or PlatformNotSupportedException)
        {
            // Not a console window.
        }
    }

    public void Clear() => Console.Clear();

    public (int Width, int Height) WindowSize
    {
        get
        {
            try
            {
                return Console.IsOutputRedirected ? (120, 30) : (Math.Max(20, Console.WindowWidth), Math.Max(5, Console.WindowHeight));
            }
            catch (IOException)
            {
                return (120, 30);
            }
        }
    }

    public bool OpenWindow(string[] unspokenArgs) => PrivateWindow.TryOpen(unspokenArgs);

    public void CopyToClipboard(string value, int seconds) => Clipboard.CopyWithAutoClear(value, seconds);

    public void OpenBrowser(string url)
    {
        var psi = OperatingSystem.IsWindows()
            ? new ProcessStartInfo(url) { UseShellExecute = true }
            : new ProcessStartInfo(OperatingSystem.IsMacOS() ? "open" : "xdg-open", url);
        Process.Start(psi)?.Dispose();
    }

    public bool HasTool(string tool) => Fido2Tools.FindTool(tool) is not null;

    public string? ListSudoRules() => OperatingSystem.IsWindows() ? null : Service.RootEquivalence.Run("sudo", "-n", "-l");

    public string RunTool(string tool, string[] args, string stdin) => Fido2Tools.RunLocal(tool, args, stdin);

    public bool UserFileExists(string path) => File.Exists(path);

    public string ReadUserFile(string path) => File.ReadAllText(path);

    public void WriteUserFile(string path, string content) => File.WriteAllText(path, content);
}
