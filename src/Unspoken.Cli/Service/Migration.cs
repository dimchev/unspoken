using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Unspoken.Core;

namespace Unspoken.Cli.Service;

/// <summary>
/// Moves vault folders between a user's home and the service. Root never opens a path inside a user's home: the user
/// owns it, so it could be full of symlinks to /etc/shadow or /root. Instead a helper runs AS that user (setpriv) and
/// passes regular files over a pipe; root only writes into folders it created itself.
/// </summary>
internal static class Migration
{
    private const long MaxTotalBytes = 64L * 1024 * 1024;
    private const int MaxDepth = 4;

    // ---- user side (runs as the user: 'unspoken service __export|__finish|__import DIR') ---------------------

    public static int RunHelper(string action, string dir)
    {
        try
        {
            return action switch
            {
                "__export" => Export(dir),
                "__finish" => Finish(dir),
                _ => Import(dir),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or FormatException)
        {
            throw new UnspokenException(ex.Message);
        }
    }

    /// <summary>Prints the folder's regular files as JSON. Skips symlinks, locks and unlocked-session files.</summary>
    public static int Export(string dir)
    {
        var files = new JsonArray();
        long total = 0;
        foreach (var (relative, full) in RegularFiles(dir, "", 0))
        {
            if (Skipped(relative))
            {
                continue;
            }

            var bytes = File.ReadAllBytes(full);
            total += bytes.Length;
            if (total > MaxTotalBytes)
            {
                throw new UnspokenException($"{dir} is larger than expected for a vault folder; not migrating it.");
            }

            files.Add((JsonNode)new JsonObject { ["path"] = relative, ["data"] = Convert.ToBase64String(bytes) });
        }

        using var stdout = Console.OpenStandardOutput();
        stdout.Write(System.Text.Encoding.UTF8.GetBytes(new JsonObject { ["files"] = files }.ToJsonString()));
        return 0;
    }

    /// <summary>After a successful copy: wipe portable session files and rename the old folder. Prints the new name.</summary>
    public static int Finish(string dir)
    {
        WipeSessions(dir);
        if (Environment.GetEnvironmentVariable("UNSPOKEN_MIGRATE_RUNTIME") is { Length: > 0 } runtime && IsPlainDirectory(runtime))
        {
            WipeSessions(runtime);
        }

        var moved = $"{dir}.migrated-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}";
        Directory.Move(dir, moved);
        Console.Out.Write(moved);
        return 0;
    }

    /// <summary>Writes files (JSON on stdin) into a new vault folder of this user.</summary>
    public static int Import(string dir)
    {
        if (File.Exists(Path.Combine(dir, "vault.json")))
        {
            throw new UnspokenException($"{dir} already holds a vault; not overwriting it.");
        }

        var json = JsonNode.Parse(Console.In.ReadToEnd())?["files"]?.AsArray() ?? throw new UnspokenException("No files received.");
        WriteFiles(dir, json);
        return 0;
    }

    // ---- root side -------------------------------------------------------------------------------------------

    /// <summary>Copies the user's portable vault into <paramref name="target"/> (a folder root creates). Returns the renamed old folder.</summary>
    public static string? IntoService(string helper, UserAccount user, string source, string target, string? runtimeDir)
    {
        var export = RunAsUser(helper, user, ["service", "__export", source], stdin: null);
        if (export.Code != 0)
        {
            throw new UnspokenException($"Couldn't read {source} as {user.Name}: {export.Error.Trim()}");
        }

        var files = JsonNode.Parse(export.Output)?["files"]?.AsArray() ?? throw new UnspokenException("The export was empty.");
        if (!files.Any(f => (string?)f?["path"] == "vault.json"))
        {
            throw new UnspokenException($"No vault.json among {source}'s regular files; not migrating.");
        }

        WriteFiles(target, files);
        var finish = RunAsUser(helper, user, ["service", "__finish", source], stdin: null,
            runtimeDir is null ? null : new Dictionary<string, string> { ["UNSPOKEN_MIGRATE_RUNTIME"] = runtimeDir });
        if (finish.Code != 0)
        {
            throw new UnspokenException($"Copied the vault, but couldn't rename {source}: {finish.Error.Trim()}");
        }

        return finish.Output.Trim();
    }

    /// <summary>Copies a service vault folder (regular files only) back into the user's home, written by the user.</summary>
    public static void IntoHome(string helper, UserAccount user, string serviceDir, string target)
    {
        var files = new JsonArray();
        foreach (var (relative, full) in RegularFiles(serviceDir, "", 0))
        {
            if (Skipped(relative))
            {
                continue;
            }

            files.Add((JsonNode)new JsonObject { ["path"] = relative, ["data"] = Convert.ToBase64String(File.ReadAllBytes(full)) });
        }

        var import = RunAsUser(helper, user, ["service", "__import", target], new JsonObject { ["files"] = files }.ToJsonString());
        if (import.Code != 0)
        {
            throw new UnspokenException($"Couldn't restore into {target} as {user.Name}: {import.Error.Trim()}");
        }
    }

    // ---- shared ----------------------------------------------------------------------------------------------

    /// <summary>Locks, unlocked sessions and the guess counter belong to one place; they never move with a vault.</summary>
    private static bool Skipped(string relative) =>
        Path.GetFileName(relative) is var name && (name.EndsWith(".lock", StringComparison.Ordinal) || name is "session.bin" or "attempts.json");

    internal sealed record UserAccount(string Name, uint Uid, uint Gid, string Home);

    internal static UserAccount? LookUp(string nameOrUid)
    {
        var entry = Exec("getent", ["passwd", nameOrUid], null, null).Output.Trim().Split(':');
        return entry.Length >= 7
               && uint.TryParse(entry[2], NumberStyles.None, CultureInfo.InvariantCulture, out var uid)
               && uint.TryParse(entry[3], NumberStyles.None, CultureInfo.InvariantCulture, out var gid)
            ? new UserAccount(entry[0], uid, gid, entry[5])
            : null;
    }

    /// <summary>A path segment list we're willing to write: no '..', no absolute paths, no hidden tricks.</summary>
    internal static bool IsSafeRelativePath(string path)
    {
        if (path.Length is 0 or > 200 || path.StartsWith('/') || path.Contains('\\', StringComparison.Ordinal) || path.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        var segments = path.Split('/');
        return segments.Length <= MaxDepth + 1 && segments.All(s => s.Length > 0 && s != "." && s != "..");
    }

    private static void WriteFiles(string root, JsonArray files)
    {
        const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        CreateDirectory(root);
        foreach (var file in files)
        {
            var path = (string?)file?["path"] ?? "";
            if (!IsSafeRelativePath(path))
            {
                throw new UnspokenException($"Refusing a file named '{path}'.");
            }

            var full = Path.Combine(root, path);
            var parent = root;
            foreach (var segment in path.Split('/')[..^1])
            {
                parent = Path.Combine(parent, segment);
                CreateDirectory(parent);
            }

            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = Private;
            }

            using var stream = new FileStream(full, options); // CreateNew: never follows or replaces an existing entry
            stream.Write(Convert.FromBase64String((string?)file?["data"] ?? ""));
        }
    }

    private static void CreateDirectory(string path)
    {
        if (new DirectoryInfo(path) is { Exists: true, LinkTarget: not null })
        {
            throw new UnspokenException($"Refusing to write through the symlink {path}.");
        }

        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private static IEnumerable<(string Relative, string Full)> RegularFiles(string dir, string prefix, int depth)
    {
        if (depth > MaxDepth || !IsPlainDirectory(dir))
        {
            yield break;
        }

        foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos())
        {
            if (entry.LinkTarget is not null)
            {
                continue; // symlinks are never followed
            }

            var relative = prefix.Length == 0 ? entry.Name : prefix + "/" + entry.Name;
            if (entry is DirectoryInfo)
            {
                foreach (var nested in RegularFiles(entry.FullName, relative, depth + 1))
                {
                    yield return nested;
                }
            }
            else if (entry is FileInfo f && IsRegular(f) && f.Length > 0) // FIFOs and devices report 0: never opened
            {
                yield return (relative, entry.FullName);
            }
        }
    }

    private static bool IsRegular(FileInfo file) =>
        (file.Attributes & (FileAttributes.Device | FileAttributes.ReparsePoint)) == 0;

    private static bool IsPlainDirectory(string path) => new DirectoryInfo(path) is { Exists: true, LinkTarget: null };

    private static void WipeSessions(string dir)
    {
        foreach (var (relative, full) in RegularFiles(dir, "", 0).ToList())
        {
            if (Path.GetFileName(relative) == "session.bin")
            {
                // Regular file of our own (never a symlink): overwrite, then delete.
                using (var stream = new FileStream(full, FileMode.Open, FileAccess.Write))
                {
                    stream.Write(new byte[stream.Length]);
                }

                File.Delete(full);
            }
        }
    }

    private static (int Code, string Output, string Error) RunAsUser(string helper, UserAccount user, string[] args, string? stdin,
        Dictionary<string, string>? env = null)
    {
        var setpriv = new[] { "/usr/bin/setpriv", "/bin/setpriv", "/usr/sbin/setpriv" }.FirstOrDefault(File.Exists)
            ?? throw new UnspokenException("setpriv (util-linux) is needed to read the user's files as that user.");
        string[] full =
        [
            $"--reuid={user.Uid}", $"--regid={user.Gid}", "--init-groups", "--inh-caps=-all", "--", helper, .. args,
        ];
        var environment = new Dictionary<string, string>(env ?? [])
        {
            ["HOME"] = user.Home,
            ["USER"] = user.Name,
            ["LOGNAME"] = user.Name,
        };
        return Exec(setpriv, full, stdin, environment);
    }

    private static (int Code, string Output, string Error) Exec(string file, string[] args, string? stdin, Dictionary<string, string>? env)
    {
        var psi = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = "/",
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        if (env is not null)
        {
            foreach (var key in psi.Environment.Keys.Where(k => k.StartsWith("UNSPOKEN_", StringComparison.Ordinal) || k.StartsWith("XDG_", StringComparison.Ordinal)).ToList())
            {
                psi.Environment.Remove(key);
            }

            foreach (var (key, value) in env)
            {
                psi.Environment[key] = value;
            }
        }

        try
        {
            using var p = Process.Start(psi)!;
            if (stdin is not null)
            {
                p.StandardInput.Write(stdin);
                p.StandardInput.Close();
            }

            var error = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(TimeSpan.FromSeconds(60))) // e.g. a FIFO planted where a file should be
            {
                p.Kill(entireProcessTree: true);
                return (124, "", $"{Path.GetFileName(file)} timed out");
            }

            p.WaitForExit();
            return (p.ExitCode, output.Result, error.Result);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return (127, "", $"{file} not found");
        }
    }
}
