using System.Security.Cryptography;
using System.Text;

namespace Unspoken.Core;

/// <summary>Resolves where Unspoken keeps its files. Never uses the system temp directory.</summary>
public sealed class UnspokenPaths
{
    public UnspokenPaths(string dataDir, string sessionDir, string sessionProtection)
    {
        DataDir = dataDir;
        SessionDir = sessionDir;
        SessionProtection = sessionProtection;
    }

    public string DataDir { get; }
    public string SessionDir { get; }

    /// <summary>Human-readable description of how the unlocked session key is protected at rest.</summary>
    public string SessionProtection { get; }

    public string VaultFile => Path.Combine(DataDir, "vault.json");
    public string ConfigFile => Path.Combine(DataDir, "config.json");
    public string AuditFile => Path.Combine(DataDir, "audit.jsonl");
    public string VaultLockFile => Path.Combine(DataDir, ".vault.lock");
    public string AuditLockFile => Path.Combine(DataDir, ".audit.lock");
    public string SessionFile => Path.Combine(SessionDir, "session.bin");

    public static UnspokenPaths Resolve()
    {
        var overrideHome = Environment.GetEnvironmentVariable("UNSPOKEN_HOME");
        var dataDir = !string.IsNullOrWhiteSpace(overrideHome)
            ? Path.GetFullPath(overrideHome)
            : DefaultDataDir();

        if (OperatingSystem.IsWindows())
        {
            return new UnspokenPaths(dataDir, Path.Combine(dataDir, "session"),
                "DPAPI, bound to your Windows user account");
        }

        var runtimeDir = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        if (!string.IsNullOrWhiteSpace(runtimeDir) && Directory.Exists(runtimeDir))
        {
            // One session per vault, so UNSPOKEN_HOME vaults don't share a session.
            var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dataDir)))[..12].ToLowerInvariant();
            return new UnspokenPaths(dataDir, Path.Combine(runtimeDir, "unspoken", id),
                "XDG_RUNTIME_DIR (RAM-backed, owner-only, wiped at logout)");
        }

        return new UnspokenPaths(dataDir, Path.Combine(dataDir, "session"),
            "owner-only file on disk (no XDG_RUNTIME_DIR available - weaker)");
    }

    private static string DefaultDataDir()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Unspoken");
        }

        var xdgData = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        if (!string.IsNullOrWhiteSpace(xdgData))
        {
            return Path.Combine(xdgData, "unspoken");
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share", "unspoken");
    }
}
