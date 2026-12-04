namespace Unspoken.Core;

public sealed record TeamStoreEntry(string Name, DateTimeOffset Modified);

/// <summary>
/// Where a team's files live: a shared folder, or an Unspoken Hub. Paths are relative with '/' ("log/000001.json").
/// Every file is already encrypted and/or signed by members, so a store only needs to keep bytes.
/// </summary>
public interface ITeamStore
{
    /// <summary>Folder path or Hub URL, for messages and as the team's location.</summary>
    string Location { get; }

    /// <summary>The *.json files directly in <paramref name="dir"/> ("" for the root).</summary>
    IReadOnlyList<TeamStoreEntry> List(string dir);

    /// <summary>The file's bytes, or null if it doesn't exist (or is larger than <paramref name="maxBytes"/>).</summary>
    byte[]? Read(string path, int maxBytes);

    void Write(string path, byte[] data);

    /// <summary>Creates the file only if it doesn't exist yet. False if it does (someone else won the race).</summary>
    bool TryCreate(string path, byte[] data);

    /// <summary>No error if it's already gone.</summary>
    void Delete(string path);
}

/// <summary>Opens the store for a team location. Remote (Hub) stores are supplied by the app, because Core has no network code.</summary>
public static class TeamStores
{
    /// <summary>Builds a Hub store; gets the vault for the Hub credentials stored in it.</summary>
    public static Func<string, SecretVault, ITeamStore>? Remote { get; set; }

    public static bool IsRemote(string location) =>
        location.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || location.StartsWith("http://", StringComparison.OrdinalIgnoreCase);

    /// <summary>Set when shared-folder teams can't work here (hardened mode: the service can't read the user's folders).</summary>
    public static string? FolderStoresUnavailable { get; set; }

    public static ITeamStore Open(string location, SecretVault vault) =>
        IsRemote(location)
            ? (Remote ?? throw new UnspokenException("Unspoken Hub support is not available in this build."))(location, vault)
            : FolderStoresUnavailable is { } reason
                ? throw new UnspokenException(reason, ExitCode.Usage)
                : new FolderTeamStore(location);
}

/// <summary>A plain folder (SMB, OneDrive, Dropbox, git). No owner-only modes: it's shared on purpose.</summary>
public sealed class FolderTeamStore(string folder) : ITeamStore
{
    public string Location { get; } = Path.GetFullPath(folder);

    public IReadOnlyList<TeamStoreEntry> List(string dir)
    {
        var full = Full(dir);
        return Directory.Exists(full)
            ? Directory.GetFiles(full, "*.json").Select(f => new TeamStoreEntry(Path.GetFileName(f), File.GetLastWriteTimeUtc(f))).ToList()
            : [];
    }

    public byte[]? Read(string path, int maxBytes)
    {
        try
        {
            var info = new FileInfo(Full(path));
            return info.Exists && info.Length <= maxBytes ? File.ReadAllBytes(info.FullName) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>tmp + rename, so readers (and sync tools) never see half a file.</summary>
    public void Write(string path, byte[] data)
    {
        var full = Full(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        var tmp = $"{full}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tmp, data);
            File.Move(tmp, full, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                File.Delete(tmp);
            }
        }
    }

    public bool TryCreate(string path, byte[] data)
    {
        var full = Full(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        try
        {
            using var fs = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.Write(data);
            fs.Flush(flushToDisk: true);
            return true;
        }
        catch (IOException) when (File.Exists(full))
        {
            return false;
        }
    }

    public void Delete(string path)
    {
        try
        {
            File.Delete(Full(path));
        }
        catch (IOException)
        {
            // A sync tool may hold it briefly; a leftover file is ignored by readers.
        }
    }

    private string Full(string relative) =>
        relative.Length == 0 ? Location : Path.Combine(Location, relative.Replace('/', Path.DirectorySeparatorChar));
}
