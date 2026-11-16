using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Unspoken.Core;

public enum AuditKeyStatus
{
    Unchanged,
    Created,

    /// <summary>audit.pub was missing and was written again.</summary>
    Restored,

    /// <summary>audit.pub held a different key (tampering?) and was replaced.</summary>
    Replaced,
}

/// <summary>
/// Append-only, hash-chained audit log (JSON Lines). Never records secret values.
/// Tamper-evident (edits/deletions in the middle break the chain), not tamper-proof. Once the vault has an audit key,
/// secret names, details and agent names are encrypted to it: writable while locked, readable only when unlocked.
/// </summary>
public sealed class AuditLog(UnspokenPaths paths, TimeProvider? time = null)
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private const int MaxDetailLength = 300;
    private static readonly byte[] KeyLabel = Encoding.ASCII.GetBytes("unspoken/v1/audit");
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public void Record(string action, bool ok, string? secret = null, string? detail = null, string? agent = null)
    {
        using var auditLock = SecureFile.AcquireLock(paths.AuditLockFile, TimeSpan.FromSeconds(10));
        var entry = new AuditEntry
        {
            Ts = _time.GetUtcNow().ToString("O", CultureInfo.InvariantCulture),
            Action = action,
            Secret = secret,
            Ok = ok,
            Detail = detail is { Length: > MaxDetailLength } ? detail[..MaxDetailLength] : detail,
            User = Environment.UserName,
            Agent = agent ?? Environment.GetEnvironmentVariable("UNSPOKEN_AGENT"),
            Pid = Environment.ProcessId,
            Prev = ReadLastHash(),
        };

        if (ReadPublicKey() is { } publicKey &&
            Encrypt(publicKey, new AuditPrivatePart { Secret = entry.Secret, Detail = entry.Detail, Agent = entry.Agent }, entry.Ts) is { } enc)
        {
            entry.Enc = enc;
            entry.Secret = entry.Detail = entry.Agent = null;
        }

        entry.Hash = ComputeHash(entry);
        SecureFile.AppendAllText(paths.AuditFile, JsonSerializer.Serialize(entry, UnspokenCompactJson.Default.AuditEntry) + "\n");
    }

    /// <summary>Creates the vault's audit key if needed and makes sure audit.pub matches it (an agent may have replaced it).</summary>
    public AuditKeyStatus SyncKey(SecretVault vault)
    {
        var created = vault.EnsureAuditKey();
        var expected = Convert.ToBase64String(vault.AuditPublicKey!);
        var current = File.Exists(paths.AuditKeyFile) ? File.ReadAllText(paths.AuditKeyFile).Trim() : null;
        if (current == expected)
        {
            return created ? AuditKeyStatus.Created : AuditKeyStatus.Unchanged;
        }

        SecureFile.WriteAllBytesAtomic(paths.AuditKeyFile, Encoding.ASCII.GetBytes(expected));
        return created ? AuditKeyStatus.Created : current is null ? AuditKeyStatus.Restored : AuditKeyStatus.Replaced;
    }

    /// <summary>Copies of the entries with encrypted fields filled in (needs the unlocked vault).</summary>
    public static IReadOnlyList<AuditEntry> Decrypt(IReadOnlyList<AuditEntry> entries, SecretVault vault)
    {
        if (vault.AuditPrivateKey is not { } privateKey)
        {
            return entries;
        }

        using var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(privateKey, out _);
        return entries.Select(e =>
        {
            if (e.Enc is null)
            {
                return e;
            }

            var copy = new AuditEntry
            {
                Ts = e.Ts, Action = e.Action, Ok = e.Ok, User = e.User, Pid = e.Pid, Prev = e.Prev, Hash = e.Hash, Enc = e.Enc,
            };
            if (TryDecrypt(key, e.Enc, e.Ts) is { } part)
            {
                (copy.Secret, copy.Detail, copy.Agent) = (part.Secret, part.Detail, part.Agent);
            }
            else
            {
                copy.Detail = "[encrypted to a different key]";
            }

            return copy;
        }).ToList();
    }

    private byte[]? ReadPublicKey()
    {
        try
        {
            return File.Exists(paths.AuditKeyFile) ? Convert.FromBase64String(File.ReadAllText(paths.AuditKeyFile).Trim()) : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>ECIES: ephemeral P-256 ECDH -> SHA-256 key -> AES-256-GCM. Format: 1 | len(2) | ephemeral SPKI | nonce | tag | ciphertext.</summary>
    private static string? Encrypt(byte[] publicKey, AuditPrivatePart part, string ts)
    {
        try
        {
            using var recipient = ECDiffieHellman.Create();
            recipient.ImportSubjectPublicKeyInfo(publicKey, out _);
            using var recipientKey = recipient.PublicKey;
            using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var spki = ephemeral.ExportSubjectPublicKeyInfo();
            var aesKey = ephemeral.DeriveKeyFromHash(recipientKey, HashAlgorithmName.SHA256, KeyLabel, null);
            var plaintext = JsonSerializer.SerializeToUtf8Bytes(part, UnspokenCompactJson.Default.AuditPrivatePart);
            try
            {
                var sealedData = VaultCrypto.Seal(aesKey, plaintext, Encoding.UTF8.GetBytes(ts));
                var output = new byte[3 + spki.Length + sealedData.Nonce.Length + sealedData.Tag.Length + sealedData.Ciphertext.Length];
                output[0] = 1;
                output[1] = (byte)(spki.Length >> 8);
                output[2] = (byte)spki.Length;
                var offset = 3;
                foreach (var chunk in new[] { spki, sealedData.Nonce, sealedData.Tag, sealedData.Ciphertext })
                {
                    chunk.CopyTo(output, offset);
                    offset += chunk.Length;
                }

                return Convert.ToBase64String(output);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch (CryptographicException)
        {
            return null; // a broken audit.pub must not block the action; the next unlock restores it
        }
    }

    private static AuditPrivatePart? TryDecrypt(ECDiffieHellman key, string enc, string ts)
    {
        try
        {
            var data = Convert.FromBase64String(enc);
            var spkiLength = (data[1] << 8) | data[2];
            if (data[0] != 1 || data.Length < 3 + spkiLength + VaultCrypto.NonceSize + VaultCrypto.TagSize)
            {
                return null;
            }

            using var ephemeral = ECDiffieHellman.Create();
            ephemeral.ImportSubjectPublicKeyInfo(data.AsSpan(3, spkiLength), out _);
            using var ephemeralKey = ephemeral.PublicKey;
            var aesKey = key.DeriveKeyFromHash(ephemeralKey, HashAlgorithmName.SHA256, KeyLabel, null);
            var offset = 3 + spkiLength;
            var sealedData = new Sealed(data[offset..(offset + VaultCrypto.NonceSize)],
                data[(offset + VaultCrypto.NonceSize + VaultCrypto.TagSize)..],
                data[(offset + VaultCrypto.NonceSize)..(offset + VaultCrypto.NonceSize + VaultCrypto.TagSize)]);
            try
            {
                var plaintext = VaultCrypto.Open(aesKey, sealedData, Encoding.UTF8.GetBytes(ts));
                return JsonSerializer.Deserialize(plaintext, UnspokenCompactJson.Default.AuditPrivatePart);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException or IndexOutOfRangeException or ArgumentException)
        {
            return null;
        }
    }

    public IReadOnlyList<AuditEntry> ReadAll()
    {
        if (!File.Exists(paths.AuditFile))
        {
            return [];
        }

        var result = new List<AuditEntry>();
        foreach (var line in File.ReadLines(paths.AuditFile))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var entry = JsonSerializer.Deserialize(line, UnspokenCompactJson.Default.AuditEntry);
                if (entry is { Ts: null } or { Action: null } or { User: null } or { Prev: null } or { Hash: null })
                {
                    // Tampered: required fields set to null. Report it like any other damaged line.
                    result.Add(new AuditEntry { Action = "<corrupted line>" });
                }
                else if (entry is not null)
                {
                    result.Add(entry);
                }
            }
            catch (JsonException)
            {
                result.Add(new AuditEntry { Action = "<corrupted line>" });
            }
        }

        return result;
    }

    /// <summary>Returns null if the chain is intact, otherwise the 1-based number of the first bad entry.</summary>
    public int? Verify()
    {
        var expectedPrev = GenesisHash;
        var entries = ReadAll();
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (e.Prev != expectedPrev || e.Hash != ComputeHash(e))
            {
                return i + 1;
            }

            expectedPrev = e.Hash;
        }

        return null;
    }

    internal static string ComputeHash(AuditEntry e)
    {
        // Length-prefixed fields: unambiguous and independent of JSON formatting.
        var sb = new StringBuilder();
        foreach (var field in new[]
                 {
                     e.Prev, e.Ts, e.Action, e.Secret ?? "\0", e.Ok ? "1" : "0", e.Detail ?? "\0", e.User, e.Agent ?? "\0",
                     e.Pid.ToString(CultureInfo.InvariantCulture),
                 })
        {
            sb.Append(field.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(field).Append(';');
        }

        // Appended only when present, so hashes of older plaintext entries stay valid.
        if (e.Enc is not null)
        {
            sb.Append("enc:").Append(e.Enc.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(e.Enc).Append(';');
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    private string ReadLastHash()
    {
        if (!File.Exists(paths.AuditFile))
        {
            return GenesisHash;
        }

        using var fs = new FileStream(paths.AuditFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        const int tailSize = 8192;
        fs.Seek(Math.Max(0, fs.Length - tailSize), SeekOrigin.Begin);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        var lastLine = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
        if (lastLine is null)
        {
            return GenesisHash;
        }

        try
        {
            return JsonSerializer.Deserialize(lastLine, UnspokenCompactJson.Default.AuditEntry)?.Hash ?? GenesisHash;
        }
        catch (JsonException)
        {
            return GenesisHash; // Chain break will show up in Verify().
        }
    }
}
