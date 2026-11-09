using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Unspoken.Core;

/// <summary>
/// Append-only, hash-chained audit log (JSON Lines). Never records secret values.
/// Tamper-evident (edits/deletions in the middle break the chain), not tamper-proof.
/// </summary>
public sealed class AuditLog(UnspokenPaths paths, TimeProvider? time = null)
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private const int MaxDetailLength = 300;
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
        entry.Hash = ComputeHash(entry);
        SecureFile.AppendAllText(paths.AuditFile, JsonSerializer.Serialize(entry, UnspokenCompactJson.Default.AuditEntry) + "\n");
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
                if (entry is not null)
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
