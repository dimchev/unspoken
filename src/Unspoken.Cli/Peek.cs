using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// How a human sees a secret without it ever reaching an agent:
///  1. Human proof: the master password (agents never know it) - not just "an unlocked session".
///  2. Out-of-band display: a NEW private console window the agent's terminal can't capture,
///     or a clipboard copy excluded from history/cloud sync that clears itself.
///  3. Nothing is ever written to the calling terminal's stdout/stderr.
/// And 'check' answers "is it this value?" without showing anything.
/// </summary>
internal static class Peek
{
    public static int Run(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--seconds"], ["--copy", "--here", "--window-child"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(
                "Usage: unspoken peek <name> [--copy] [--here] [--seconds 20]\n" +
                "Default: opens a private window. --copy: clipboard (excluded from history, auto-clears). " +
                "--here: this terminal (only if no AI agent can read it).",
                ExitCode.Usage);
        }

        var name = SecretName.Validate(a.Positionals[0]);
        var seconds = int.TryParse(a.Get("--seconds") ?? "20", NumberStyles.None, CultureInfo.InvariantCulture, out var s)
            ? Math.Clamp(s, 5, 120)
            : 20;
        ctx.RequireVault();

        if (a.Has("--window-child"))
        {
            return RunInPrivateWindow(ctx, name, seconds);
        }

        if (a.Has("--copy"))
        {
            var value = ReadWithHumanProof(ctx, name, "clipboard");
            Host.Current.CopyToClipboard(value, seconds);
            Terminal.Info(OperatingSystem.IsWindows()
                ? $"Copied '{name}'. Excluded from clipboard history and cloud sync; cleared in {seconds}s."
                : OperatingSystem.IsMacOS()
                    ? $"Copied '{name}'. Marked concealed for clipboard managers, this Mac only (no Universal Clipboard); cleared in {seconds}s."
                    : $"Copied '{name}' for a single paste.");
            return 0;
        }

        if (a.Has("--here"))
        {
            Terminal.Warn("This shows the value in THIS terminal. If an AI agent can read this terminal, it will see it.");
            if (!Terminal.Confirm("Continue anyway?", defaultYes: false))
            {
                return (int)ExitCode.Error;
            }

            Show(name, ReadWithHumanProof(ctx, name, "terminal"), seconds);
            return 0;
        }

        if (Host.Current.OpenWindow(["peek", name, "--window-child", "--seconds", seconds.ToString(CultureInfo.InvariantCulture)]))
        {
            Terminal.Info("Opened a private window. Type your master password there; the value is shown only in that window.");
            return 0;
        }

        throw new UnspokenException(
            "Couldn't open a private window here (no desktop session or terminal emulator found). " +
            "Use --copy, or --here in a terminal no AI agent can read.",
            ExitCode.Usage);
    }

    /// <summary>"Is the stored value X?" - prints only match / no match. Never reveals anything else.</summary>
    public static int Check(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken check <name>   (type the value you expect; answers match / no match)", ExitCode.Usage);
        }

        var name = a.Positionals[0];
        Terminal.RequireInteractive("Checking a value");
        string stored;
        using (var vault = ctx.OpenVault(writable: false))
        {
            stored = SecretResolver.Resolve(vault, name, ctx.Broker.SourceFactory);
        }

        var guess = Terminal.ReadSecret($"Type the value you expect for '{name}' (hidden): ");
        var guessBytes = Encoding.UTF8.GetBytes(guess);
        var storedBytes = Encoding.UTF8.GetBytes(stored);
        var match = CryptographicOperations.FixedTimeEquals(guessBytes, storedBytes);
        Array.Clear(guess);
        CryptographicOperations.ZeroMemory(guessBytes);
        CryptographicOperations.ZeroMemory(storedBytes);

        ctx.Audit.Record("check", ok: true, secret: name, detail: match ? "match" : "no match");
        if (!match)
        {
            Thread.Sleep(1000); // make guessing slow
        }

        Terminal.Info(match ? "Match." : "No match.");
        return match ? 0 : (int)ExitCode.Error;
    }

    private static int RunInPrivateWindow(Context ctx, string name, int seconds)
    {
        try
        {
            Host.Current.SetTitle("Unspoken - private view");
            Terminal.Info("Unspoken - private view");
            Terminal.Info("This window is separate from your AI agent's terminal.");
            Terminal.Info();
            Show(name, ReadWithHumanProof(ctx, name, "window"), seconds);
            return 0;
        }
        catch (UnspokenException ex)
        {
            Terminal.Info($"unspoken: {ex.Message}");
            Terminal.Info("Press any key to close.");
            Host.Current.ReadKey();
            return (int)ex.Code;
        }
    }

    private static string ReadWithHumanProof(Context ctx, string name, string via)
    {
        using var vault = HumanGate.Open(ctx, $"Viewing '{name}'", writable: false);
        var value = SecretResolver.Resolve(vault, name, ctx.Broker.SourceFactory);
        ctx.Audit.Record("peek", ok: true, secret: name, detail: via);
        return value;
    }

    private static void Show(string name, string value, int seconds)
    {
        if (!Host.Current.StdoutIsTerminal)
        {
            throw new UnspokenException("Output is redirected; refusing to print a secret.", ExitCode.Usage);
        }

        EnterPrivateScreen();
        try
        {
            Console.Out.WriteLine();
            Console.Out.WriteLine($"  {name}");
            Console.Out.WriteLine();
            Console.Out.WriteLine($"    {value}");
            Console.Out.WriteLine();
            Console.Out.WriteLine($"  [C] copy to clipboard (excluded from history, auto-clears)   [any other key] close");
            var deadline = DateTime.UtcNow.AddSeconds(seconds);
            while (DateTime.UtcNow < deadline)
            {
                Console.Out.Write($"\r  Closing in {(int)(deadline - DateTime.UtcNow).TotalSeconds + 1,3}s ");
                if (Host.Current.KeyAvailable)
                {
                    var key = Host.Current.ReadKey();
                    if (key.Key != ConsoleKey.C)
                    {
                        break;
                    }

                    Host.Current.CopyToClipboard(value, seconds);
                    Console.Out.WriteLine("\r  Copied.                      ");
                }

                Thread.Sleep(200);
            }
        }
        finally
        {
            LeavePrivateScreen();
        }
    }

    private static void EnterPrivateScreen()
    {
        if (OperatingSystem.IsWindows())
        {
            Host.Current.Clear();
        }
        else
        {
            Console.Out.Write("\u001b[?1049h\u001b[H\u001b[2J"); // alternate screen: nothing lands in scrollback
        }
    }

    private static void LeavePrivateScreen()
    {
        if (OperatingSystem.IsWindows())
        {
            Host.Current.Clear();
        }
        else
        {
            Console.Out.Write("\u001b[2J\u001b[?1049l");
        }
    }
}

internal static class PrivateWindow
{
    /// <summary>
    /// AppleScript that opens a new Terminal.app window running unspoken. A new Terminal window does not inherit our
    /// environment, so UNSPOKEN_HOME is passed explicitly. Paths are shell-quoted, then AppleScript-escaped.
    /// </summary>
    internal static string[] MacTerminalScript(string exe, IEnumerable<string> childArgs, string? unspokenHome)
    {
        static string Sh(string s) => "'" + s.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        static string AppleScript(string s) => s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);

        var command = (unspokenHome is null ? "" : $"export UNSPOKEN_HOME={Sh(unspokenHome)}; ")
                      + $"clear; exec {Sh(exe)} {string.Join(' ', childArgs)}";
        return
        [
            "tell application \"Terminal\"",
            "activate",
            $"do script \"{AppleScript(command)}\"",
            "end tell",
        ];
    }
    /// <summary>Re-launches unspoken with <paramref name="childArgs"/> in a new window. Args must be plain tokens.</summary>
    /// <param name="exe">The unspoken binary to run (hardened mode: the root-installed client); default: this one.</param>
    public static bool TryOpen(string[] childArgs, string? exe = null)
    {
        exe ??= Environment.ProcessPath;
        if (exe is null || System.Reflection.Assembly.GetEntryAssembly()?.GetName().Name != "unspoken"
            || Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            || childArgs.Any(a => a.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            // ShellExecute gives the console app its own new console window.
            Process.Start(new ProcessStartInfo(exe, string.Join(' ', childArgs)) { UseShellExecute = true })?.Dispose();
            return true;
        }

        if (OperatingSystem.IsMacOS())
        {
            // No desktop session over SSH: then fall back to manual approval / --copy.
            if (Environment.GetEnvironmentVariable("SSH_CONNECTION") is { Length: > 0 })
            {
                return false;
            }

            var psi = new ProcessStartInfo("/usr/bin/osascript") { UseShellExecute = false };
            foreach (var line in MacTerminalScript(exe, childArgs, Environment.GetEnvironmentVariable("UNSPOKEN_HOME")))
            {
                psi.ArgumentList.Add("-e");
                psi.ArgumentList.Add(line);
            }

            try
            {
                using var p = Process.Start(psi);
                return p is not null && p.WaitForExit(TimeSpan.FromSeconds(10)) && p.ExitCode == 0;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY"))
            && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")))
        {
            return false;
        }

        (string Terminal, string[] Prefix)[] terminals =
        [
            ("x-terminal-emulator", ["-e"]),
            ("gnome-terminal", ["--"]),
            ("konsole", ["-e"]),
            ("xfce4-terminal", ["-x"]),
            ("kitty", []),
            ("alacritty", ["-e"]),
            ("xterm", ["-e"]),
        ];

        foreach (var (terminal, prefix) in terminals)
        {
            var psi = new ProcessStartInfo(terminal) { UseShellExecute = false };
            foreach (var arg in prefix.Append(exe).Concat(childArgs))
            {
                psi.ArgumentList.Add(arg);
            }

            try
            {
                Process.Start(psi)?.Dispose();
                return true;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // Not installed; try the next one.
            }
        }

        return false;
    }
}
