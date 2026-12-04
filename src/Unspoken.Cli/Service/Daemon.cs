using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// The hardened-mode daemon ('unspoken service daemon', run by systemd as the 'unspoken' account). Listens on a unix
/// socket every local user may connect to; the kernel tells us who connected (SO_PEERCRED), and that uid alone picks
/// the vault folder. Each connection gets its own worker process; we relay bytes and never parse secrets here.
/// </summary>
internal static class Daemon
{
    private const int MaxConnectionsPerUser = 32;
    private static readonly ConcurrentDictionary<uint, int> Connections = new();

    public static async Task<int> RunAsync(ServiceSettings settings, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new UnspokenException("Hardened mode is Linux-only for now.", ExitCode.Usage);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(settings.Socket)!);
        CreatePrivateDirectory(settings.RuntimeDir);
        CreatePrivateDirectory(Path.Combine(settings.DataDir, "users"));
        if (File.Exists(settings.Socket))
        {
            File.Delete(settings.Socket);
        }

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(settings.Socket));
        // Everyone may connect; the peer uid decides which vault they reach.
        Chmod(settings.Socket, (UnixFileMode)0b110_110_110);
        listener.Listen(128);
        Log($"unspoken service {App.Version} listening on {settings.Socket}");

        while (!cancellationToken.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            _ = Task.Run(() => Serve(settings, client), CancellationToken.None);
        }

        return 0;
    }

    /// <summary>struct ucred { pid_t pid; uid_t uid; gid_t gid; } of the connected process, from the kernel.</summary>
    internal static (int Pid, uint Uid) PeerCredentials(Socket socket)
    {
        const int SolSocket = 1;
        const int SoPeerCred = 17;
        var buffer = new byte[12];
        var length = socket.GetRawSocketOption(SolSocket, SoPeerCred, buffer);
        if (length < 12)
        {
            throw new UnspokenException("Couldn't read the caller's credentials.");
        }

        return (BinaryPrimitives.ReadInt32LittleEndian(buffer), BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(4)));
    }

    private static async Task Serve(ServiceSettings settings, Socket client)
    {
        using (client)
        {
            int pid;
            uint uid;
            try
            {
                (pid, uid) = PeerCredentials(client);
            }
            catch (Exception ex) when (ex is SocketException or UnspokenException)
            {
                Log($"rejected a connection: {ex.Message}");
                return;
            }

            if (Connections.AddOrUpdate(uid, 1, (_, n) => n + 1) > MaxConnectionsPerUser)
            {
                Connections.AddOrUpdate(uid, 0, (_, n) => n - 1);
                Log($"uid {uid}: too many connections");
                return;
            }

            try
            {
                await RelayToWorker(settings, client, pid, uid).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // One broken connection must not stop the daemon.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                Log($"uid {uid}: {ex.GetType().Name}: {ex.Message}");
            }
            finally
            {
                Connections.AddOrUpdate(uid, 0, (_, n) => n - 1);
            }
        }
    }

    private static async Task RelayToWorker(ServiceSettings settings, Socket client, int pid, uint uid)
    {
        var data = settings.UserDataDir(uid);
        var runtime = settings.UserRuntimeDir(uid);
        CreatePrivateDirectory(data);
        CreatePrivateDirectory(runtime);

        var (file, prefix) = SelfCommand();
        var psi = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in prefix.Append("__serve"))
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var key in psi.Environment.Keys.Where(k => k.StartsWith("UNSPOKEN_", StringComparison.Ordinal)
                                                             || k.StartsWith("XDG_", StringComparison.Ordinal)).ToList())
        {
            psi.Environment.Remove(key);
        }

        psi.Environment["UNSPOKEN_HOME"] = data;
        psi.Environment["XDG_RUNTIME_DIR"] = runtime;
        psi.Environment["HOME"] = data; // tools the service runs (psql, ...) keep their state per user too
        psi.Environment["UNSPOKEN_SERVICE_PEER_UID"] = uid.ToString(CultureInfo.InvariantCulture);
        psi.Environment["UNSPOKEN_SERVICE_PEER_PID"] = pid.ToString(CultureInfo.InvariantCulture);

        using var worker = Process.Start(psi) ?? throw new UnspokenException("Couldn't start a worker.");
        await using var connection = new NetworkStream(client, ownsSocket: false);
        var toWorker = Task.Run(async () =>
        {
            try
            {
                await connection.CopyToAsync(worker.StandardInput.BaseStream).ConfigureAwait(false);
            }
            catch (IOException)
            {
                // Either side closed.
            }
            finally
            {
                try
                {
                    worker.StandardInput.Close(); // client gone: the worker sees EOF and stops
                }
                catch (IOException)
                {
                    // Worker already gone.
                }
            }
        });
        var toClient = Task.Run(async () =>
        {
            try
            {
                await worker.StandardOutput.BaseStream.CopyToAsync(connection).ConfigureAwait(false);
            }
            catch (IOException)
            {
                // Either side closed.
            }
        });
        var log = Task.Run(async () =>
        {
            while (await worker.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                Log($"uid {uid} pid {pid}: {line}");
            }
        });

        await toClient.ConfigureAwait(false);
        try
        {
            client.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
            // Already closed.
        }

        if (!worker.WaitForExit(TimeSpan.FromSeconds(5)))
        {
            worker.Kill(entireProcessTree: true);
        }

        await Task.WhenAll(toWorker, log).ConfigureAwait(false);
    }

    /// <summary>How to start this same program again (a published binary, or 'dotnet unspoken.dll' in development).</summary>
    internal static (string File, string[] Prefix) SelfCommand()
    {
        var exe = Environment.ProcessPath ?? throw new UnspokenException("Can't find the unspoken executable.");
        if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return (exe, [Path.Combine(AppContext.BaseDirectory, "unspoken.dll")]);
        }

        return (exe, []);
    }

    internal static void CreatePrivateDirectory(string path)
    {
        Directory.CreateDirectory(path);
        Chmod(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    internal static void Chmod(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    private static void Log(string message) => Console.Error.WriteLine(message);
}
