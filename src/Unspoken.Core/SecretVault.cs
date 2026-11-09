using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Unspoken.Core;

/// <summary>
/// Envelope-encrypted vault: a random 256-bit data key (DEK) encrypts the payload;
/// the DEK is wrapped by a key derived from the master password. A wrong password
/// simply fails the AES-GCM tag check - nothing password-derived is stored.
/// </summary>
public sealed class SecretVault : IDisposable
{
    private static readonly byte[] KeyAad = Encoding.ASCII.GetBytes("unspoken/v1/wrapped-key");
    private static readonly byte[] PayloadAad = Encoding.ASCII.GetBytes("unspoken/v1/payload");
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);

    private readonly UnspokenPaths _paths;
    private readonly VaultFileModel _file;
    private readonly VaultPayload _payload;
    private readonly FileStream? _writeLock;
    private byte[] _dek;

    private SecretVault(UnspokenPaths paths, byte[] dek, VaultFileModel file, VaultPayload payload, FileStream? writeLock)
    {
        _paths = paths;
        _dek = dek;
        _file = file;
        _payload = payload;
        _writeLock = writeLock;
    }

    public int Count => _payload.Secrets.Count;

    public static bool Exists(UnspokenPaths paths) => File.Exists(paths.VaultFile);

    /// <summary>Creates a new vault and returns its data key (caller owns and must zero it).</summary>
    public static byte[] Create(UnspokenPaths paths, ReadOnlySpan<char> password, int iterations = VaultCrypto.DefaultIterations)
    {
        var writeLock = SecureFile.AcquireLock(paths.VaultLockFile, LockTimeout);
        try
        {
            if (Exists(paths))
            {
                throw new UnspokenException($"A vault already exists at {paths.DataDir}.");
            }

            var salt = RandomNumberGenerator.GetBytes(VaultCrypto.SaltSize);
            var dek = RandomNumberGenerator.GetBytes(VaultCrypto.KeySize);
            var kek = VaultCrypto.DeriveKek(password, salt, iterations);
            try
            {
                var file = new VaultFileModel
                {
                    Iterations = iterations,
                    Salt = salt,
                    WrappedKey = SealedModel.From(VaultCrypto.Seal(kek, dek, KeyAad)),
                };

                var vault = new SecretVault(paths, (byte[])dek.Clone(), file, new VaultPayload(), writeLock);
                writeLock = null; // ownership moved to vault
                using (vault)
                {
                    vault.Save();
                }

                return dek;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
        finally
        {
            writeLock?.Dispose();
        }
    }

    /// <summary>Verifies the master password and returns the data key (caller owns and must zero it).</summary>
    public static byte[] UnwrapKey(UnspokenPaths paths, ReadOnlySpan<char> password)
    {
        var file = ReadFile(paths);
        var kek = VaultCrypto.DeriveKek(password, file.Salt, file.Iterations);
        try
        {
            return VaultCrypto.Open(kek, file.WrappedKey.ToSealed(), KeyAad);
        }
        catch (CryptographicException)
        {
            throw new UnspokenException("Wrong master password (or the vault file was modified).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Re-wraps the data key under a new master password. Secrets are not re-encrypted.</summary>
    public static void ChangePassword(UnspokenPaths paths, ReadOnlySpan<char> currentPassword, ReadOnlySpan<char> newPassword)
    {
        using var writeLock = SecureFile.AcquireLock(paths.VaultLockFile, LockTimeout);
        var dek = UnwrapKey(paths, currentPassword);
        var file = ReadFile(paths);
        var salt = RandomNumberGenerator.GetBytes(VaultCrypto.SaltSize);
        var kek = VaultCrypto.DeriveKek(newPassword, salt, VaultCrypto.DefaultIterations);
        try
        {
            file.Salt = salt;
            file.Iterations = VaultCrypto.DefaultIterations;
            file.WrappedKey = SealedModel.From(VaultCrypto.Seal(kek, dek, KeyAad));
            SecureFile.WriteAllBytesAtomic(paths.VaultFile, JsonSerializer.SerializeToUtf8Bytes(file, UnspokenCompactJson.Default.VaultFileModel));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>Opens the vault with a data key. The vault copies the key; the caller still owns <paramref name="dek"/>.</summary>
    public static SecretVault Open(UnspokenPaths paths, ReadOnlySpan<byte> dek, bool writable)
    {
        var writeLock = writable ? SecureFile.AcquireLock(paths.VaultLockFile, LockTimeout) : null;
        try
        {
            var file = ReadFile(paths);
            byte[] plaintext;
            try
            {
                plaintext = VaultCrypto.Open(dek, file.Payload.ToSealed(), PayloadAad);
            }
            catch (CryptographicException)
            {
                throw new UnspokenException(
                    "The unlocked session does not match this vault (or the vault file was modified). Run 'unspoken unlock' again.",
                    ExitCode.Locked);
            }

            VaultPayload payload;
            try
            {
                payload = JsonSerializer.Deserialize(plaintext, UnspokenCompactJson.Default.VaultPayload) ?? new VaultPayload();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            payload.Secrets = new Dictionary<string, SecretEntry>(payload.Secrets, StringComparer.OrdinalIgnoreCase);
            payload.Policies = new Dictionary<string, AgentPolicy>(payload.Policies, StringComparer.OrdinalIgnoreCase);
            payload.Sources = new Dictionary<string, SourceConfig>(payload.Sources, StringComparer.OrdinalIgnoreCase);
            payload.Downstreams = new Dictionary<string, DownstreamServer>(payload.Downstreams, StringComparer.OrdinalIgnoreCase);
            var vault = new SecretVault(paths, dek.ToArray(), file, payload, writeLock);
            writeLock = null;
            return vault;
        }
        finally
        {
            writeLock?.Dispose();
        }
    }

    public IReadOnlyList<SecretInfo> List(string? tag = null) =>
        _payload.Secrets.Values
            .Where(s => tag is null || s.Tags.Contains(tag, StringComparer.OrdinalIgnoreCase))
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .Select(ToInfo)
            .ToList();

    public bool Contains(string name) => _payload.Secrets.ContainsKey(name);

    public SecretInfo? Find(string name) => _payload.Secrets.TryGetValue(name, out var e) ? ToInfo(e) : null;

    /// <summary>Only for injecting into a child process or building redaction patterns. Never print this.</summary>
    /// <remarks>Linked secrets have no local value: resolve them with <see cref="SecretResolver"/>.</remarks>
    public string GetValueForInjection(string name)
    {
        var entry = _payload.Secrets.TryGetValue(name, out var e)
            ? e
            : throw new UnspokenException($"Secret '{name}' not found.", ExitCode.NotFound);
        return entry.Source is null
            ? entry.Value
            : throw new UnspokenException($"'{name}' is linked to an external source and has no local value.");
    }

    /// <summary>Name/value pairs of every locally stored secret, for output redaction.</summary>
    public IEnumerable<KeyValuePair<string, string>> AllValuesForRedaction() =>
        _payload.Secrets.Values.Where(e => e.Source is null).Select(e => new KeyValuePair<string, string>(e.Name, e.Value));

    // ---- External sources (Azure Key Vault, ...) ------------------------------------------

    public IReadOnlyDictionary<string, SourceConfig> Sources => _payload.Sources;

    public void SetSource(string name, SourceConfig config)
    {
        SecretName.Validate(name);
        _payload.Sources[name] = config;
    }

    public bool RemoveSource(string name)
    {
        var linked = _payload.Secrets.Values.Where(e => e.Source is not null && Same(e.Source, name)).Select(e => e.Name).ToList();
        if (linked.Count > 0)
        {
            throw new UnspokenException($"Source '{name}' is still used by: {string.Join(", ", linked)}. Remove those first.", ExitCode.Usage);
        }

        return _payload.Sources.Remove(name);
    }

    /// <summary>Creates or replaces a secret that points to an external source instead of holding a value.</summary>
    public void Link(string name, string source, string externalName, string? externalVersion, IEnumerable<string>? tags = null,
        string? description = null, bool? sensitive = null)
    {
        SecretName.Validate(name);
        if (!_payload.Sources.ContainsKey(source))
        {
            throw new UnspokenException($"Unknown source '{source}'. Add it first: unspoken source add ...", ExitCode.NotFound);
        }

        var now = DateTimeOffset.UtcNow;
        _payload.Secrets.TryGetValue(name, out var existing);
        _payload.Secrets[name] = new SecretEntry
        {
            Name = existing?.Name ?? name,
            Value = "",
            Tags = (tags ?? existing?.Tags ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Description = description ?? existing?.Description,
            Sensitive = sensitive ?? existing?.Sensitive ?? false,
            Created = existing?.Created ?? now,
            Updated = now,
            Source = source,
            ExternalName = externalName,
            ExternalVersion = externalVersion,
            AllowedHosts = existing?.AllowedHosts ?? [],
        };
    }

    public (string Source, string ExternalName, string? Version)? GetLink(string name)
    {
        var e = Entry(name);
        return e.Source is null ? null : (e.Source, e.ExternalName ?? name, e.ExternalVersion);
    }

    public void Set(string name, string value, IEnumerable<string>? tags = null, string? description = null, bool generated = false,
        bool? sensitive = null)
    {
        SecretName.Validate(name);
        if (value.Length < SecretName.MinValueLength)
        {
            throw new UnspokenException(
                $"Secret values must be at least {SecretName.MinValueLength} characters (shorter values can't be reliably redacted).",
                ExitCode.Usage);
        }

        var now = DateTimeOffset.UtcNow;
        var created = _payload.Secrets.TryGetValue(name, out var existing) ? existing.Created : now;
        _payload.Secrets[name] = new SecretEntry
        {
            Name = existing?.Name ?? name,
            Value = value,
            Tags = (tags ?? existing?.Tags ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Description = description ?? existing?.Description,
            Generated = generated,
            Sensitive = sensitive ?? existing?.Sensitive ?? false,
            Created = created,
            Updated = now,
            AllowedHosts = existing?.AllowedHosts ?? [],
        };
    }

    public void SetSensitive(string name, bool sensitive) => Entry(name).Sensitive = sensitive;

    public bool Remove(string name)
    {
        _payload.Grants.RemoveAll(g => Same(g.Secret, name));
        return _payload.Secrets.Remove(name);
    }

    // ---- Agent policies --------------------------------------------------------------------

    public IReadOnlyDictionary<string, AgentPolicy> Policies => _payload.Policies;

    /// <summary>The agent's own policy, else the "default" policy, else allow-all.</summary>
    public AgentPolicy EffectivePolicy(string agent) =>
        _payload.Policies.TryGetValue(agent, out var own) ? own
        : _payload.Policies.TryGetValue(AgentName.Default, out var fallback) ? fallback
        : new AgentPolicy();

    public void SetPolicy(string agent, AgentPolicy policy) => _payload.Policies[agent] = policy;

    public bool RemovePolicy(string agent) => _payload.Policies.Remove(agent);

    /// <summary>True if the agent's policy allows the secret at all (approval may still be needed).</summary>
    public bool IsVisibleTo(string agent, string name)
    {
        var policy = EffectivePolicy(agent);
        var e = Entry(name);
        return !Matches(policy.Deny, e) && Matches(policy.Allow, e);
    }

    public bool RequiresApproval(string agent, string name)
    {
        var e = Entry(name);
        return (e.Sensitive || Matches(EffectivePolicy(agent).Approve, e)) && !HasGrant(agent, e.Name);
    }

    public AccessResult Evaluate(string agent, IEnumerable<string> names)
    {
        var policy = EffectivePolicy(agent);
        var needsApproval = new List<string>();
        foreach (var name in names)
        {
            // Gateway tools ("tool:github.merge_pull_request") follow the tool rules; grants work the same way.
            if (name.StartsWith(ToolPrefix, StringComparison.OrdinalIgnoreCase))
            {
                var tool = name[ToolPrefix.Length..];
                if (MatchesName(policy.ToolDeny, tool))
                {
                    return new AccessResult(AccessDecision.Denied, $"Policy for agent '{agent}' denies tool '{tool}'.", []);
                }

                if (!MatchesName(policy.ToolAllow, tool))
                {
                    return new AccessResult(AccessDecision.Denied, $"Tool '{tool}' is not on agent '{agent}''s tool allow list.", []);
                }

                if (MatchesName(policy.ToolApprove, tool) && !HasGrant(agent, name))
                {
                    needsApproval.Add(name);
                }

                continue;
            }

            var e = Entry(name);
            if (Matches(policy.Deny, e))
            {
                return new AccessResult(AccessDecision.Denied, $"Policy for agent '{agent}' denies secret '{e.Name}'.", []);
            }

            if (!Matches(policy.Allow, e))
            {
                return new AccessResult(AccessDecision.Denied, $"Secret '{e.Name}' is not on agent '{agent}''s allow list.", []);
            }

            if ((e.Sensitive || Matches(policy.Approve, e)) && !HasGrant(agent, e.Name))
            {
                needsApproval.Add(e.Name);
            }
        }

        return needsApproval.Count > 0
            ? new AccessResult(AccessDecision.NeedsApproval, null, needsApproval)
            : new AccessResult(AccessDecision.Allowed, null, []);
    }

    // ---- Approval requests and time-limited grants -----------------------------------------

    public IReadOnlyList<AccessRequest> PendingRequests()
    {
        PruneExpired();
        return _payload.Requests.ToList();
    }

    public IReadOnlyList<AccessGrant> ActiveGrants()
    {
        PruneExpired();
        return _payload.Grants.ToList();
    }

    /// <summary>Records an approval request (or returns the id of an identical pending one).</summary>
    public string CreateRequest(string agent, IReadOnlyList<string> secrets, string? command)
    {
        PruneExpired();
        var existing = _payload.Requests.FirstOrDefault(r =>
            Same(r.Agent, agent) && r.Secrets.Order(StringComparer.OrdinalIgnoreCase)
                .SequenceEqual(secrets.Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase));
        if (existing is not null)
        {
            return existing.Id;
        }

        var id = RandomNumberGenerator.GetString("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 5);
        _payload.Requests.Add(new AccessRequest
        {
            Id = id,
            Agent = agent,
            Secrets = secrets.ToList(),
            Command = command,
            Created = DateTimeOffset.UtcNow,
        });
        return id;
    }

    public AccessRequest? FindRequest(string id)
    {
        PruneExpired();
        return _payload.Requests.FirstOrDefault(r => Same(r.Id, id));
    }

    public AccessRequest Approve(string id, TimeSpan duration)
    {
        var request = FindRequest(id) ?? throw new UnspokenException($"No pending request '{id}'.", ExitCode.NotFound);
        var expires = DateTimeOffset.UtcNow + duration;
        foreach (var secret in request.Secrets)
        {
            _payload.Grants.RemoveAll(g => Same(g.Agent, request.Agent) && Same(g.Secret, secret));
            _payload.Grants.Add(new AccessGrant { Agent = request.Agent, Secret = secret, Expires = expires });
        }

        _payload.Requests.Remove(request);
        return request;
    }

    public bool Deny(string id) => _payload.Requests.RemoveAll(r => Same(r.Id, id)) > 0;

    // ---- MCP gateway: downstream servers and tool rules ------------------------------------

    public const string ToolPrefix = "tool:";

    public IReadOnlyDictionary<string, DownstreamServer> Downstreams => _payload.Downstreams;

    /// <summary>Adds or replaces a downstream MCP server (loosening: callers must require human proof).</summary>
    public void SetDownstream(string name, DownstreamServer server)
    {
        DownstreamName.Validate(name);
        if (string.IsNullOrWhiteSpace(server.Command))
        {
            throw new UnspokenException("A downstream server needs a command.", ExitCode.Usage);
        }

        foreach (var (envVar, secret) in server.SecretEnv)
        {
            if (!SecretName.IsValidEnvVar(envVar))
            {
                throw new UnspokenException($"'{envVar}' is not a valid environment variable name.", ExitCode.Usage);
            }

            SecretName.Validate(secret);
        }

        _payload.Downstreams[name] = server;
    }

    public bool RemoveDownstream(string name) => _payload.Downstreams.Remove(name);

    /// <summary>Tool visible to the agent at all (approval may still be needed).</summary>
    public bool IsToolVisible(string agent, string qualifiedTool)
    {
        var policy = EffectivePolicy(agent);
        return !MatchesName(policy.ToolDeny, qualifiedTool) && MatchesName(policy.ToolAllow, qualifiedTool);
    }

    public bool ToolRequiresApproval(string agent, string qualifiedTool) =>
        MatchesName(EffectivePolicy(agent).ToolApprove, qualifiedTool) && !HasGrant(agent, ToolPrefix + qualifiedTool);

    private static bool MatchesName(IEnumerable<string> patterns, string name) => patterns.Any(p => GlobMatches(p, name));

    /// <summary>Marks a request as prompted; false if a pop-up was already shown within <paramref name="quiet"/>.</summary>
    public bool TryMarkPrompted(string id, TimeSpan quiet)
    {
        var request = FindRequest(id);
        var now = DateTimeOffset.UtcNow;
        if (request is null || (request.Prompted is { } last && now - last < quiet))
        {
            return false;
        }

        request.Prompted = now;
        return true;
    }

    public HumanProofSettings HumanProof => _payload.HumanProof;

    public void SetHumanProof(HumanProofSettings settings) => _payload.HumanProof = settings;

    public void RevokeGrants(string? agent = null) =>
        _payload.Grants.RemoveAll(g => agent is null || Same(g.Agent, agent));

    public void Save()
    {
        if (_writeLock is null)
        {
            throw new InvalidOperationException("Vault was opened read-only.");
        }

        PruneExpired();
        var json = JsonSerializer.SerializeToUtf8Bytes(_payload, UnspokenCompactJson.Default.VaultPayload);
        try
        {
            _file.Payload = SealedModel.From(VaultCrypto.Seal(_dek, json, PayloadAad));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }

        SecureFile.WriteAllBytesAtomic(_paths.VaultFile, JsonSerializer.SerializeToUtf8Bytes(_file, UnspokenCompactJson.Default.VaultFileModel));
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_dek);
        _dek = [];
        _writeLock?.Dispose();
    }

    private static VaultFileModel ReadFile(UnspokenPaths paths)
    {
        if (!Exists(paths))
        {
            throw new UnspokenException("No vault found. A human should run 'unspoken setup' first.", ExitCode.Locked);
        }

        try
        {
            var file = JsonSerializer.Deserialize(File.ReadAllBytes(paths.VaultFile), UnspokenCompactJson.Default.VaultFileModel);
            if (file is null || file.Format != 1)
            {
                throw new UnspokenException("Unsupported or corrupted vault file.");
            }

            return file;
        }
        catch (JsonException)
        {
            throw new UnspokenException("Corrupted vault file.");
        }
    }

    private static SecretInfo ToInfo(SecretEntry e) =>
        new(e.Name, e.Tags, e.Description, e.Generated, e.Sensitive, e.Created, e.Updated,
            e.Source is null ? null : $"{e.Source}:{e.ExternalName}{(e.ExternalVersion is null ? "" : "@" + e.ExternalVersion)}",
            e.AllowedHosts);

    // ---- HTTP host bindings ----------------------------------------------------------------

    /// <summary>Adds a host the secret may be sent to (loosening: callers must require human proof).</summary>
    public void AllowHost(string name, string hostPattern)
    {
        var pattern = HostPattern.Normalize(hostPattern);
        var e = Entry(name);
        if (!e.AllowedHosts.Contains(pattern, StringComparer.OrdinalIgnoreCase))
        {
            e.AllowedHosts.Add(pattern);
        }
    }

    /// <summary>Removes a host binding (tightening).</summary>
    public bool DenyHost(string name, string hostPattern)
    {
        var pattern = HostPattern.Normalize(hostPattern);
        return Entry(name).AllowedHosts.RemoveAll(h => Same(h, pattern)) > 0;
    }

    public IReadOnlyList<string> AllowedHostsOf(string name) => Entry(name).AllowedHosts;

    private static readonly TimeSpan RequestLifetime = TimeSpan.FromHours(1);

    private SecretEntry Entry(string name) =>
        _payload.Secrets.TryGetValue(name, out var e)
            ? e
            : throw new UnspokenException(
                $"Secret '{name}' not found. Ask the user to add it with 'unspoken set {name}' in their own terminal.",
                ExitCode.NotFound);

    private bool HasGrant(string agent, string secret) =>
        _payload.Grants.Any(g => Same(g.Agent, agent) && Same(g.Secret, secret) && g.Expires > DateTimeOffset.UtcNow);

    private void PruneExpired()
    {
        var now = DateTimeOffset.UtcNow;
        _payload.Grants.RemoveAll(g => g.Expires <= now);
        _payload.Requests.RemoveAll(r => r.Created + RequestLifetime <= now);
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Patterns: "*" / name globs with * and ?, or "tag:&lt;name&gt;".</summary>
    internal static bool Matches(IEnumerable<string> patterns, SecretEntry e) =>
        patterns.Any(p => p.StartsWith("tag:", StringComparison.OrdinalIgnoreCase)
            ? e.Tags.Contains(p[4..], StringComparer.OrdinalIgnoreCase)
            : GlobMatches(p, e.Name));

    private static bool GlobMatches(string pattern, string name)
    {
        var regex = "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*", StringComparison.Ordinal)
            .Replace("\\?", ".", StringComparison.Ordinal) + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(name, regex,
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(100));
    }
}
