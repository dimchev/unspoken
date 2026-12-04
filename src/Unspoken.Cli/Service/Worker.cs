using System.Globalization;
using System.Text;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// Runs ONE client command inside the service ('unspoken __serve', started by the daemon as the service account,
/// stdin/stdout = the client's connection). The vault, the unlocked session and every policy decision live here,
/// where the user's agents can't read them. The client only relays the terminal and does user-side actions.
/// </summary>
internal static class Worker
{
    /// <summary>Commands a client may not run inside the service.</summary>
    private static readonly HashSet<string> Forbidden = new(StringComparer.OrdinalIgnoreCase) { "__serve", "service", "__clipclear" };

    /// <summary>Environment a client may pass through (everything else comes from the daemon).</summary>
    private static readonly string[] ClientEnvironment = ["UNSPOKEN_AGENT", "TERM", "LANG", "LC_ALL", "COLORTERM"];

    public static async Task<int> RunAsync()
    {
        var channel = new FrameChannel(Console.OpenStandardInput(), Console.OpenStandardOutput());
        var hello = channel.Read();
        if (hello is not { Type: FrameType.Hello } first)
        {
            return (int)ExitCode.Usage;
        }

        var request = first.Json();
        if (Json.Int(request, "v") != FrameChannel.ProtocolVersion)
        {
            Fail(channel, $"This Unspoken client speaks a different protocol than the service ({App.Version}). Use the installed client: " +
                          $"{ServiceSettings.DefaultClientPath}", ExitCode.Usage);
            return (int)ExitCode.Usage;
        }

        var argv = Json.Strings(request, "argv");
        if (argv.Length == 0 || Forbidden.Contains(argv[0]))
        {
            Fail(channel, argv.Length == 0 ? "No command." : $"'{argv[0]}' can't run inside the Unspoken service.", ExitCode.Usage);
            return (int)ExitCode.Usage;
        }

        foreach (var name in ClientEnvironment)
        {
            Environment.SetEnvironmentVariable(name, null);
        }

        foreach (var (name, value) in Json.Map(request, "env").Where(kv => ClientEnvironment.Contains(kv.Key, StringComparer.Ordinal)))
        {
            Environment.SetEnvironmentVariable(name, value);
        }

        var callerPid = int.TryParse(Environment.GetEnvironmentVariable("UNSPOKEN_SERVICE_PEER_PID"), NumberStyles.None,
            CultureInfo.InvariantCulture, out var pid) ? pid : 0;
        var host = new RemoteHost(channel, request, callerPid);
        Host.Current = host;
        ChildProcesses.Start = host.StartChild;
        PasswordThrottle.Enabled = true;
        PasswordThrottle.Warn = Terminal.Warn; // the vault can't be copied out here, so online guessing is what remains
        TeamStores.FolderStoresUnavailable =
            "Shared-folder teams don't work in hardened mode: the Unspoken service can't read your folders. Use an Unspoken Hub team.";

        var utf8 = new UTF8Encoding(false);
        var log = new StreamWriter(Console.OpenStandardError(), utf8) { AutoFlush = true }; // the daemon's journal
        var stdout = new StreamWriter(new FrameOutStream(channel, FrameType.Stdout), utf8) { AutoFlush = true };
        var stderr = new StreamWriter(new FrameOutStream(channel, FrameType.Stderr), utf8) { AutoFlush = true };
        Console.SetOut(stdout);
        Console.SetError(stderr);
        Console.SetIn(new InputTextReader(host.Input));

        new Thread(() => ReadLoop(channel, host)) { IsBackground = true, Name = "unspoken-worker-reader" }.Start();

        int code;
        try
        {
            code = await App.RunAsync(argv).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Report anything unexpected to the user instead of dying silently.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            await stderr.WriteLineAsync($"unspoken: internal error in the service: {ex.GetType().Name}: {ex.Message}").ConfigureAwait(false);
            await log.WriteLineAsync(ex.ToString()).ConfigureAwait(false);
            code = 1;
        }

        Finish(channel, stdout, stderr, code);
        return code;
    }

    private static void ReadLoop(FrameChannel channel, RemoteHost host)
    {
        try
        {
            while (channel.Read() is { } frame)
            {
                if (frame.Type == FrameType.Interrupt)
                {
                    // Ctrl+C: the user's children got SIGINT from their terminal; with none running, stop the command.
                    if (!host.HasRunningChildren)
                    {
                        Finish(channel, Console.Out, Console.Error, 130);
                    }

                    continue;
                }

                host.Dispatch(frame);
            }
        }
        catch (UnspokenException)
        {
            // Malformed frame: treat like a disconnect.
        }

        // Client gone: nothing can be shown or approved any more.
        host.Disconnected();
        Environment.Exit(130);
    }

    private static void Finish(FrameChannel channel, TextWriter stdout, TextWriter stderr, int code)
    {
        try
        {
            stdout.Flush();
            stderr.Flush();
            channel.WriteJson(FrameType.Exit, 0, new System.Text.Json.Nodes.JsonObject { ["code"] = code });
        }
        catch (IOException)
        {
            // Client already gone.
        }

        Environment.Exit(code);
    }

    private static void Fail(FrameChannel channel, string message, ExitCode code)
    {
        channel.Write(FrameType.Stderr, 0, Encoding.UTF8.GetBytes($"unspoken: {message}\n"));
        channel.WriteJson(FrameType.Exit, 0, new System.Text.Json.Nodes.JsonObject { ["code"] = (int)code });
    }
}
