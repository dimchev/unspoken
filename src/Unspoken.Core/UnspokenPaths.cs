using System.Security.Cryptography;
using System.Text;

namespace Unspoken.Core;

/// <summary>Resolves where Unspoken keeps its files. Never uses the system temp directory.</summary>
public sealed class UnspokenPaths
{
    public UnspokenPaths(string dataDir, string sessionDir, string sessionProtection, string? keychainAccount = null)
    {
        DataDir = dataDir;
        SessionDir = sessionDir;
        SessionProtection = sessionProtection;
        KeychainAccount = keychainAccount;
    }

    public string DataDir { get; }
    public string SessionDir { get; }

    /// <summary>Human-readable description of how the unlocked session key is protected at rest.</summary>
    public string SessionProtection { get; }

    /// <summary>macOS: Keychain account holding the unlocked session (null elsewhere).</summary>
    public string? KeychainAccount { get; }

    public string VaultFile => Path.Combine(DataDir, "vault.json");
    public string ConfigFile => Path.Combine(DataDir, "config.json");
    public string AuditFile => Path.Combine(DataDir, "audit.jsonl");

    /// <summary>Public key new audit entries are encrypted to (the private key is inside the vault).</summary>
    public string AuditKeyFile => Path.Combine(DataDir, "audit.pub");
    public string VaultLockFile => Path.Combine(DataDir, ".vault.lock");
    public string AuditLockFile => Path.Combine(DataDir, ".audit.lock");
    public string SessionFile => Path.Combine(SessionDir, "session.bin");

    public static UnspokenPaths Resolve()
    {
        var overrideHome = Environment.GetEnvironmentVariable("UNSPOKEN_HOME");
        var dataDir = !string.IsNullOrWhiteSpace(overrideHome)
            ? Path.GetFullPath(overrideHome)
            : DefaultDataDir(CurrentOs, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetEnvironmentVariable("XDG_DATA_HOME"),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

        // One session per vault, so UNSPOKEN_HOME vaults don't share a session.
        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dataDir)))[..12].ToLowerInvariant();

        if (OperatingSystem.IsWindows())
        {
            return new UnspokenPaths(dataDir, Path.Combine(dataDir, "session"),
                "DPAPI, bound to your Windows user account");
        }

        if (OperatingSystem.IsMacOS())
        {
            // Keychain first; the session folder is only a fallback (e.g. SSH sessions with a locked keychain).
            return new UnspokenPaths(dataDir, Path.Combine(dataDir, "session"),
                "macOS login Keychain (fallback: owner-only file)", keychainAccount: $"session-{id}");
        }

        var runtimeDir = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        if (!string.IsNullOrWhiteSpace(runtimeDir) && Directory.Exists(runtimeDir))
        {
            return new UnspokenPaths(dataDir, Path.Combine(runtimeDir, "unspoken", id),
                "XDG_RUNTIME_DIR (RAM-backed, owner-only, wiped at logout)");
        }

        return new UnspokenPaths(dataDir, Path.Combine(dataDir, "session"),
            "owner-only file on disk (no XDG_RUNTIME_DIR available - weaker)");
    }

    public static string CurrentOs => OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux";

    internal static string DefaultDataDir(string os, string home, string? xdgDataHome, string? localAppData) => os switch
    {
        "windows" => Path.Combine(localAppData ?? Path.Combine(home, "AppData", "Local"), "Unspoken"),
        "macos" => Path.Combine(home, "Library", "Application Support", "Unspoken"),
        _ => !string.IsNullOrWhiteSpace(xdgDataHome)
            ? Path.Combine(xdgDataHome, "unspoken")
            : Path.Combine(home, ".local", "share", "unspoken"),
    };
}
