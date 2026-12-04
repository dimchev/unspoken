using System.Globalization;
using System.Text;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>Console I/O. Human-facing text goes to stderr so stdout stays clean for machine output.</summary>
internal static class Terminal
{
    public const int MinPasswordLength = 12;
    private const int MaxSecretInput = 8192;

    public static bool IsInteractive => Host.Current.StdinIsTerminal;

    public static void Info(string message = "") => Console.Error.WriteLine(message);

    public static void Warn(string message) => Console.Error.WriteLine($"warning: {message}");

    public static void RequireInteractive(string what)
    {
        if (!IsInteractive)
        {
            throw new UnspokenException(
                $"{what} needs a human at an interactive terminal. Agents: ask the user to run this in their own terminal.",
                ExitCode.Usage);
        }
    }

    /// <summary>Reads a line without echo. Caller must Array.Clear the result.</summary>
    public static char[] ReadSecret(string prompt)
    {
        RequireInteractive("Typing a secret");
        Console.Error.Write(prompt);
        if (Host.Current.ReadHiddenLine(MaxSecretInput) is { } line)
        {
            Console.Error.WriteLine();
            return line;
        }

        var buffer = new char[MaxSecretInput];
        var length = 0;
        try
        {
            while (true)
            {
                var key = Host.Current.ReadKey();
                if (key.Key == ConsoleKey.Enter)
                {
                    break;
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (length > 0)
                    {
                        buffer[--length] = '\0';
                    }

                    continue;
                }

                if (char.IsControl(key.KeyChar))
                {
                    continue;
                }

                if (length == buffer.Length)
                {
                    throw new UnspokenException("Input too long.", ExitCode.Usage);
                }

                buffer[length++] = key.KeyChar;
            }

            Console.Error.WriteLine();
            return buffer.AsSpan(0, length).ToArray();
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    public static char[] ReadNewPassword()
    {
        while (true)
        {
            var first = ReadSecret("  New master password: ");
            if (first.Length < MinPasswordLength)
            {
                Array.Clear(first);
                Warn($"Too short. Use at least {MinPasswordLength} characters.");
                continue;
            }

            var second = ReadSecret("  Repeat it: ");
            var same = first.AsSpan().SequenceEqual(second);
            Array.Clear(second);
            if (same)
            {
                return first;
            }

            Array.Clear(first);
            Warn("The two entries don't match. Try again.");
        }
    }

    /// <summary>For automation: first line of stdin. Caller must Array.Clear the result.</summary>
    public static char[] ReadLineFromStdin(string what)
    {
        var line = Console.In.ReadLine();
        if (string.IsNullOrEmpty(line))
        {
            throw new UnspokenException($"Expected {what} on stdin.", ExitCode.Usage);
        }

        return line.ToCharArray();
    }

    /// <summary>Reads all piped stdin, failing fast instead of hanging when nothing is piped (common in agent shells).</summary>
    public static string ReadAllStdin(TimeSpan timeout)
    {
        var read = Task.Run(() =>
        {
            using var stdin = Host.Current.OpenStdin();
            using var reader = new StreamReader(stdin, Encoding.UTF8);
            return reader.ReadToEnd();
        });

        if (!read.Wait(timeout))
        {
            throw new UnspokenException(
                "No value arrived on stdin. Pipe the value in, or use --generate to create one nobody sees.",
                ExitCode.Usage);
        }

        var text = read.Result;
        if (text.EndsWith("\r\n", StringComparison.Ordinal))
        {
            return text[..^2];
        }

        return text.EndsWith('\n') ? text[..^1] : text;
    }

    public static string Ask(string prompt, string? defaultValue = null)
    {
        RequireInteractive("This step");
        Console.Error.Write(defaultValue is null ? $"{prompt}: " : $"{prompt} [{defaultValue}]: ");
        var answer = Host.Current.ReadLine()?.Trim();
        return string.IsNullOrEmpty(answer) ? defaultValue ?? "" : answer;
    }

    public static bool Confirm(string prompt, bool defaultYes)
    {
        while (true)
        {
            var answer = Ask($"{prompt} ({(defaultYes ? "Y/n" : "y/N")})", "").ToUpperInvariant();
            if (answer.Length == 0)
            {
                return defaultYes;
            }

            if (answer is "Y" or "YES")
            {
                return true;
            }

            if (answer is "N" or "NO")
            {
                return false;
            }
        }
    }

    public static int Choose(string title, string[] options, int defaultIndex)
    {
        Info(title);
        for (var i = 0; i < options.Length; i++)
        {
            Info($"    {i + 1}) {options[i]}{(i == defaultIndex ? "   <- default" : "")}");
        }

        while (true)
        {
            var answer = Ask("  Choose", (defaultIndex + 1).ToString(CultureInfo.InvariantCulture));
            if (int.TryParse(answer, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= 1 && n <= options.Length)
            {
                return n - 1;
            }
        }
    }
}

internal static class Duration
{
    private static readonly TimeSpan Max = TimeSpan.FromDays(7);

    /// <summary>"30m", "8h", "1d", or plain minutes.</summary>
    public static TimeSpan Parse(string text)
    {
        var s = text.Trim().ToLowerInvariant();
        var unit = 'm';
        var number = s;
        if (s.Length > 0 && char.IsLetter(s[^1]))
        {
            unit = s[^1];
            number = s[..^1];
        }

        if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n <= 0)
        {
            throw Invalid(text);
        }

        var result = unit switch
        {
            's' => TimeSpan.FromSeconds(n),
            'm' => TimeSpan.FromMinutes(n),
            'h' => TimeSpan.FromHours(n),
            'd' => TimeSpan.FromDays(n),
            _ => throw Invalid(text),
        };

        return result <= Max ? result : throw new UnspokenException("Maximum unlock duration is 7 days.", ExitCode.Usage);
    }

    public static string Format(TimeSpan t) =>
        t.TotalSeconds % 60 != 0 ? $"{(int)t.TotalSeconds}s"
        : t.TotalMinutes % 1440 == 0 ? $"{(int)t.TotalDays}d"
        : t.TotalMinutes % 60 == 0 ? $"{(int)t.TotalHours}h"
        : $"{(int)t.TotalMinutes}m";

    private static UnspokenException Invalid(string text) =>
        new($"Invalid duration '{text}'. Use e.g. 30m, 8h or 1d.", ExitCode.Usage);
}
