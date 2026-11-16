using System.Diagnostics;
using System.Text;

namespace Unspoken.Core;

/// <summary>File helpers that keep data owner-only and write atomically next to the target (never in /tmp).</summary>
internal static class SecureFile
{
    private const UnixFileMode PrivateDir = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    public static void EnsureDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            return;
        }

        Directory.CreateDirectory(path, PrivateDir);
        File.SetUnixFileMode(path, PrivateDir);
    }

    public static void WriteAllBytesAtomic(string path, ReadOnlySpan<byte> data)
    {
        EnsureDirectory(Path.GetDirectoryName(path)!);
        var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tmp, CreateOptions(FileMode.CreateNew, FileShare.None, FileOptions.WriteThrough)))
            {
                fs.Write(data);
                fs.Flush(flushToDisk: true);
            }

            // Windows: antivirus or the indexer may hold the target for a moment.
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    File.Move(tmp, path, overwrite: true);
                    break;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < 5 && OperatingSystem.IsWindows())
                {
                    Thread.Sleep(50 * attempt);
                }
            }
        }
        finally
        {
            if (File.Exists(tmp))
            {
                File.Delete(tmp);
            }
        }
    }

    public static void AppendAllText(string path, string text)
    {
        EnsureDirectory(Path.GetDirectoryName(path)!);
        using var fs = new FileStream(path, CreateOptions(FileMode.Append, FileShare.Read, FileOptions.None));
        fs.Write(Encoding.UTF8.GetBytes(text));
        fs.Flush(flushToDisk: true);
    }

    /// <summary>Best-effort overwrite before delete. Not a guarantee on SSDs or copy-on-write filesystems.</summary>
    public static void Shred(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            var length = new FileInfo(path).Length;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                fs.Write(new byte[length]);
                fs.Flush(flushToDisk: true);
            }
        }
        catch (IOException)
        {
            // Still delete below.
        }

        File.Delete(path);
    }

    /// <summary>Cross-process exclusive lock (flock on Unix, share-deny on Windows).</summary>
    public static FileStream AcquireLock(string lockPath, TimeSpan timeout)
    {
        EnsureDirectory(Path.GetDirectoryName(lockPath)!);
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                var options = CreateOptions(FileMode.OpenOrCreate, FileShare.None, FileOptions.None);
                options.Access = FileAccess.ReadWrite;
                return new FileStream(lockPath, options);
            }
            catch (IOException) when (sw.Elapsed < timeout)
            {
                Thread.Sleep(50);
            }
            catch (IOException)
            {
                throw new UnspokenException("The vault is busy (another unspoken process holds the lock). Try again.");
            }
        }
    }

    private static FileStreamOptions CreateOptions(FileMode mode, FileShare share, FileOptions options)
    {
        var result = new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = share,
            Options = options,
        };

        if (!OperatingSystem.IsWindows())
        {
            result.UnixCreateMode = PrivateFile;
        }

        return result;
    }
}
