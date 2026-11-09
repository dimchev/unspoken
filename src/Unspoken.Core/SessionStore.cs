using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Unspoken.Core;

/// <summary>
/// Holds the vault's data key between commands after a human unlocks, so agents don't need the password.
/// Windows: DPAPI (CurrentUser). macOS: login Keychain. Linux: owner-only file in RAM-backed XDG_RUNTIME_DIR.
/// Threat model: stops leaks to logs, chats, temp dirs, backups and other machines. It does NOT stop
/// malicious code already running as your user while the vault is unlocked; use 'lock' and short sessions.
/// </summary>
public sealed class SessionStore(UnspokenPaths paths, TimeProvider? time = null)
{
    private const int HeaderSize = sizeof(long);
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("unspoken/v1/session");
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public void Save(ReadOnlySpan<byte> dek, DateTimeOffset expires)
    {
        var blob = new byte[HeaderSize + dek.Length];
        try
        {
            BinaryPrimitives.WriteInt64LittleEndian(blob, expires.ToUnixTimeMilliseconds());
            dek.CopyTo(blob.AsSpan(HeaderSize));

            if (UseKeychain && MacKeychain.TryWrite(paths.KeychainAccount!, Convert.ToHexString(blob)))
            {
                SecureFile.Shred(paths.SessionFile); // drop any older file fallback
                return;
            }

            var stored = Protect(blob);
            try
            {
                SecureFile.WriteAllBytesAtomic(paths.SessionFile, stored);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stored);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    /// <summary>Returns the data key if a valid, unexpired session exists (caller owns and must zero it).</summary>
    public byte[]? TryLoad(out DateTimeOffset expires)
    {
        expires = default;
        byte[] blob;
        if (UseKeychain && MacKeychain.TryRead(paths.KeychainAccount!) is { } hex)
        {
            try
            {
                blob = Convert.FromHexString(hex);
            }
            catch (FormatException)
            {
                Clear();
                return null;
            }
        }
        else if (!File.Exists(paths.SessionFile))
        {
            return null;
        }
        else
        {
            try
            {
                blob = Unprotect(File.ReadAllBytes(paths.SessionFile));
            }
            catch (Exception ex) when (ex is CryptographicException or IOException)
            {
                Clear();
                return null;
            }
        }

        try
        {
            if (blob.Length != HeaderSize + VaultCrypto.KeySize)
            {
                Clear();
                return null;
            }

            expires = DateTimeOffset.FromUnixTimeMilliseconds(BinaryPrimitives.ReadInt64LittleEndian(blob));
            if (expires <= _time.GetUtcNow())
            {
                Clear();
                return null;
            }

            return blob.AsSpan(HeaderSize).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    public bool IsUnlocked(out DateTimeOffset expires)
    {
        var dek = TryLoad(out expires);
        if (dek is null)
        {
            return false;
        }

        CryptographicOperations.ZeroMemory(dek);
        return true;
    }

    public void Clear()
    {
        if (UseKeychain)
        {
            MacKeychain.Delete(paths.KeychainAccount!);
        }

        SecureFile.Shred(paths.SessionFile);
    }

    private bool UseKeychain => OperatingSystem.IsMacOS() && paths.KeychainAccount is not null;

    private static byte[] Protect(byte[] data) =>
        OperatingSystem.IsWindows()
            ? ProtectedData.Protect(data, Entropy, DataProtectionScope.CurrentUser)
            : (byte[])data.Clone();

    private static byte[] Unprotect(byte[] data) =>
        OperatingSystem.IsWindows()
            ? ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser)
            : data;
}
