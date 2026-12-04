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
        using var attempt = PasswordThrottle.Begin(paths);
        var kek = VaultCrypto.DeriveKek(password, file.Salt, file.Iterations);
        try
        {
            var dek = VaultCrypto.Open(kek, file.WrappedKey.ToSealed(), KeyAad);
            attempt.Succeeded();
            return dek;
        }
        catch (CryptographicException)
        {
            attempt.Failed();
            throw new UnspokenException("Wrong master password (or the vault file was modified).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>
    /// Verifies the master password, then replaces the data key: the payload is re-encrypted under a fresh random key,
    /// which is wrapped under the password again. Returns the new key (caller owns and must zero it).
    /// Called on every unlock, so a data key copied out of an earlier session (session file, process memory) can't
    /// decrypt anything written after the next unlock.
    /// </summary>
    public static byte[] UnwrapAndRotateKey(UnspokenPaths paths, ReadOnlySpan<char> password) =>
        RotateKey(paths, password, newPassword: null);

    /// <summary>Changes the master password and replaces the data key (an old copied key stops working).</summary>
    public static void ChangePassword(UnspokenPaths paths, ReadOnlySpan<char> currentPassword, ReadOnlySpan<char> newPassword) =>
        CryptographicOperations.ZeroMemory(RotateKey(paths, currentPassword, newPassword.ToArray()));

    private static byte[] RotateKey(UnspokenPaths paths, ReadOnlySpan<char> password, char[]? newPassword)
    {
        using var writeLock = SecureFile.AcquireLock(paths.VaultLockFile, LockTimeout);
        var oldDek = UnwrapKey(paths, password);
        var file = ReadFile(paths);
        byte[]? plaintext = null;
        byte[]? kek = null;
        var newDek = RandomNumberGenerator.GetBytes(VaultCrypto.KeySize);
        try
        {
            try
            {
                plaintext = VaultCrypto.Open(oldDek, file.Payload.ToSealed(), PayloadAad);
            }
            catch (CryptographicException)
            {
                throw new UnspokenException("The vault file was modified (payload doesn't match its key).");
            }

            var salt = RandomNumberGenerator.GetBytes(VaultCrypto.SaltSize);
            var iterations = Math.Max(file.Iterations, VaultCrypto.DefaultIterations); // upgrade weak settings, keep stronger ones
            kek = VaultCrypto.DeriveKek(newPassword ?? password, salt, iterations);
            file.Salt = salt;
            file.Iterations = iterations;
            file.WrappedKey = SealedModel.From(VaultCrypto.Seal(kek, newDek, KeyAad));
            file.Payload = SealedModel.From(VaultCrypto.Seal(newDek, plaintext, PayloadAad));
            SecureFile.WriteAllBytesAtomic(paths.VaultFile, JsonSerializer.SerializeToUtf8Bytes(file, UnspokenCompactJson.Default.VaultFileModel));
            return newDek;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(newDek);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldDek);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            if (kek is not null)
            {
                CryptographicOperations.ZeroMemory(kek);
            }

            if (newPassword is not null)
            {
                Array.Clear(newPassword);
            }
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
            payload.Teams = new Dictionary<string, TeamLink>(payload.Teams, StringComparer.OrdinalIgnoreCase);
            payload.Hubs = new Dictionary<string, HubLogin>(payload.Hubs, StringComparer.OrdinalIgnoreCase);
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
        if (entry.Dynamic is not null)
        {
            throw new UnspokenException($"'{name}' is a dynamic secret, minted per use by 'run' or 'http'; it can't be used here.", ExitCode.Usage);
        }

        return entry.Source is null
            ? entry.Value
            : throw new UnspokenException($"'{name}' is linked to an external source and has no local value.");
    }

    /// <summary>Name/value pairs of every locally stored secret, for output redaction.</summary>
    public IEnumerable<KeyValuePair<string, string>> AllValuesForRedaction() =>
        _payload.Secrets.Values.Where(e => e.Source is null && e.Dynamic is null).Select(e => new KeyValuePair<string, string>(e.Name, e.Value));

    // ---- Dynamic secrets and their leases ---------------------------------------------------

    /// <summary>Creates or replaces a dynamic secret (loosening: callers must require human proof).</summary>
    public void SetDynamic(string name, DynamicConfig config, IEnumerable<string>? tags = null, string? description = null, bool? sensitive = null)
    {
        SecretName.Validate(name);
        if (config.CredentialRef is { } credential && (!Contains(credential) || GetLink(credential) is not null || Entry(credential).Dynamic is not null))
        {
            throw new UnspokenException($"'{credential}' must be a local Unspoken secret holding the minting credential.", ExitCode.NotFound);
        }

        var now = DateTimeOffset.UtcNow;
        _payload.Secrets.TryGetValue(name, out var existing);
        _payload.Secrets[name] = new SecretEntry
        {
            Name = existing?.Name ?? name,
            Tags = (tags ?? existing?.Tags ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Description = description ?? existing?.Description,
            Sensitive = sensitive ?? existing?.Sensitive ?? false,
            Created = existing?.Created ?? now,
            Updated = now,
            AllowedHosts = existing?.AllowedHosts ?? [],
            Dynamic = config,
        };
    }

    public DynamicConfig? GetDynamic(string name) => Entry(name).Dynamic;

    public IReadOnlyList<DynamicLease> Leases => _payload.Leases;

    public void AddLease(DynamicLease lease) => _payload.Leases.Add(lease);

    public bool RemoveLease(string id) => _payload.Leases.RemoveAll(l => l.Id == id) > 0;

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

    /// <summary>
    /// The agent's own policy (else "default", else allow-all), tightened by the organization baselines of every Hub this
    /// device is signed in to: their denials and approvals are added, and they can forbid creating secrets or require
    /// attestation. They never widen anything.
    /// </summary>
    public AgentPolicy EffectivePolicy(string agent)
    {
        var local = _payload.Policies.TryGetValue(agent, out var own) ? own
            : _payload.Policies.TryGetValue(AgentName.Default, out var fallback) ? fallback
            : new AgentPolicy();
        var org = _payload.Hubs.Values.Select(h => h.Policy).OfType<OrgPolicy>()
            .SelectMany(p => new[] { p.Agents.GetValueOrDefault(agent), p.Agents.GetValueOrDefault("*") })
            .OfType<OrgAgentPolicy>()
            .ToList();
        if (org.Count == 0)
        {
            return local;
        }

        return new AgentPolicy
        {
            Allow = [.. local.Allow],
            Deny = [.. local.Deny.Concat(org.SelectMany(o => o.Deny)).Distinct(StringComparer.OrdinalIgnoreCase)],
            Approve = [.. local.Approve.Concat(org.SelectMany(o => o.Approve)).Distinct(StringComparer.OrdinalIgnoreCase)],
            CanCreate = local.CanCreate && org.All(o => o.CanCreate),
            ToolAllow = [.. local.ToolAllow],
            ToolDeny = [.. local.ToolDeny.Concat(org.SelectMany(o => o.ToolDeny)).Distinct(StringComparer.OrdinalIgnoreCase)],
            ToolApprove = [.. local.ToolApprove.Concat(org.SelectMany(o => o.ToolApprove)).Distinct(StringComparer.OrdinalIgnoreCase)],
            // The organization's attestation rule wins: it's the one the organization can rely on.
            Attest = org.Select(o => o.Attest).OfType<AgentAttestation>().FirstOrDefault() ?? local.Attest,
        };
    }

    /// <summary>Stores the baseline last fetched from a Hub this device is signed in to.</summary>
    public void SetOrgPolicy(string hubUrl, OrgPolicy policy)
    {
        if (_payload.Hubs.TryGetValue(hubUrl, out var login))
        {
            login.Policy = policy;
        }
    }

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

    public AccessResult Evaluate(string agent, IEnumerable<string> names, string? scope = null)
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

                if (MatchesName(policy.ToolApprove, tool) && !HasGrant(agent, name, scope))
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

            if ((e.Sensitive || Matches(policy.Approve, e)) && !HasGrant(agent, e.Name, scope))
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
    public string CreateRequest(string agent, IReadOnlyList<string> secrets, string? command, string? scope = null)
    {
        PruneExpired();
        var existing = _payload.Requests.FirstOrDefault(r =>
            Same(r.Agent, agent) && r.Scope == scope && r.Secrets.Order(StringComparer.OrdinalIgnoreCase)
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
            Scope = scope,
        });
        return id;
    }

    public AccessRequest? FindRequest(string id)
    {
        PruneExpired();
        return _payload.Requests.FirstOrDefault(r => Same(r.Id, id));
    }

    /// <param name="anyCommand">Approve every use of the secrets, not only the exact command the request was for.</param>
    public AccessRequest Approve(string id, TimeSpan duration, bool anyCommand = false)
    {
        var request = FindRequest(id) ?? throw new UnspokenException($"No pending request '{id}'.", ExitCode.NotFound);
        var expires = DateTimeOffset.UtcNow + duration;
        var scope = anyCommand ? null : request.Scope;
        foreach (var secret in request.Secrets)
        {
            _payload.Grants.RemoveAll(g => Same(g.Agent, request.Agent) && Same(g.Secret, secret) && g.Scope == scope);
            _payload.Grants.Add(new AccessGrant { Agent = request.Agent, Secret = secret, Expires = expires, Scope = scope });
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
        if (server.IsRemote)
        {
            ValidateRemote(server);
        }
        else if (string.IsNullOrWhiteSpace(server.Command))
        {
            throw new UnspokenException("A downstream server needs a command or a URL.", ExitCode.Usage);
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

    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Type", "Content-Length", "Accept", "Mcp-Session-Id", "MCP-Protocol-Version", "Transfer-Encoding", "Connection",
    };

    /// <summary>https only (plain http just for this machine); no secrets in the URL, where they'd end up in logs.</summary>
    private static void ValidateRemote(DownstreamServer server)
    {
        if (!string.IsNullOrEmpty(server.Command) || server.Args.Count > 0 || server.SecretEnv.Count > 0)
        {
            throw new UnspokenException("A remote server has a URL instead of a command, arguments or environment.", ExitCode.Usage);
        }

        if (!Uri.TryCreate(server.Url, UriKind.Absolute, out var url) || url.UserInfo.Length > 0 ||
            !(url.Scheme == Uri.UriSchemeHttps || (url.Scheme == Uri.UriSchemeHttp && HostPattern.IsLoopback(url.Host))))
        {
            throw new UnspokenException($"'{server.Url}' is not an https URL (http only for localhost).", ExitCode.Usage);
        }

        if (server.Url!.Contains("{{", StringComparison.Ordinal))
        {
            throw new UnspokenException("Put secrets in headers, not in the URL.", ExitCode.Usage);
        }

        if (server.Transport is not (null or "sse"))
        {
            throw new UnspokenException("Remote transports: Streamable HTTP (default) or sse.", ExitCode.Usage);
        }

        foreach (var (header, value) in server.Headers)
        {
            if (header.Length == 0 || !header.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') || ReservedHeaders.Contains(header) ||
                value.Any(char.IsControl))
            {
                throw new UnspokenException($"'{header}' can't be set as a header for a remote server.", ExitCode.Usage);
            }

            foreach (var secret in HttpBroker.ReferencedSecrets(new BrokeredRequest { Method = "GET", Url = "https://x/", Body = value }))
            {
                SecretName.Validate(secret);
            }
        }

        if (server.OAuth is { } oauth)
        {
            foreach (var endpoint in new[] { oauth.AuthorizationEndpoint, oauth.TokenEndpoint })
            {
                if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var e) ||
                    !(e.Scheme == Uri.UriSchemeHttps || (e.Scheme == Uri.UriSchemeHttp && HostPattern.IsLoopback(e.Host))))
                {
                    throw new UnspokenException($"OAuth endpoint '{endpoint}' is not https.", ExitCode.Usage);
                }
            }
        }
    }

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

    // ---- Teams (shared folder vaults) ------------------------------------------------------

    public IReadOnlyDictionary<string, TeamLink> Teams => _payload.Teams;

    internal TeamIdentity? TeamIdentity
    {
        get => _payload.TeamIdentity;
        set => _payload.TeamIdentity = value;
    }

    /// <summary>Records a team and the matching source, so team secrets can be linked like any other source.</summary>
    internal void SetTeam(string name, TeamLink link)
    {
        SetSource(name, new SourceConfig { Kind = SourceConfig.Team, TeamName = name, VaultUrl = link.Folder, Auth = TeamVault.SourceAuth });
        _payload.Teams[name] = link;
    }

    internal void RemoveTeam(string name)
    {
        RemoveSource(name);
        _payload.Teams.Remove(name);
    }

    public HumanProofSettings HumanProof => _payload.HumanProof;

    /// <summary>The audit private key (PKCS#8), or null if this vault has none yet.</summary>
    internal byte[]? AuditPrivateKey => _payload.AuditPrivateKey;

    public IReadOnlyDictionary<string, HubLogin> Hubs => _payload.Hubs;

    public void SetHub(HubLogin login) => _payload.Hubs[login.Url] = login;

    public bool RemoveHub(string url)
    {
        if (_payload.Teams.Values.Any(t => t.Folder.StartsWith(url + "/", StringComparison.OrdinalIgnoreCase)))
        {
            throw new UnspokenException("Teams on that Hub are still set up here. Leave them first: unspoken team leave <team>", ExitCode.Usage);
        }

        return _payload.Hubs.Remove(url);
    }

    /// <summary>What an approval covers (see <see cref="Core.ApprovalScope"/>). Widening to "secret" needs human proof.</summary>
    public string ApprovalScope
    {
        get => _payload.ApprovalScope;
        set => _payload.ApprovalScope = value is Core.ApprovalScope.Command or Core.ApprovalScope.Secret
            ? value
            : throw new UnspokenException("Approval scope is 'command' or 'secret'.", ExitCode.Usage);
    }

    /// <summary>Sandbox for children holding secrets: "proxy", "offline" or "none". Loosening needs human proof.</summary>
    public string Sandbox
    {
        get => _payload.Sandbox;
        set => _payload.Sandbox = value is "proxy" or "offline" or "none"
            ? value
            : throw new UnspokenException("Sandbox modes: proxy, offline or none.", ExitCode.Usage);
    }

    internal byte[]? AuditPublicKey => _payload.AuditPublicKey;

    /// <summary>Creates the audit key pair if missing. Returns true if the vault changed (caller saves).</summary>
    internal bool EnsureAuditKey()
    {
        if (_payload.AuditPrivateKey is not null && _payload.AuditPublicKey is not null)
        {
            return false;
        }

        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        _payload.AuditPrivateKey = key.ExportPkcs8PrivateKey();
        _payload.AuditPublicKey = key.ExportSubjectPublicKeyInfo();
        return true;
    }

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
            e.Dynamic is { } d ? $"dynamic:{d.Kind}"
            : e.Source is null ? null : $"{e.Source}:{e.ExternalName}{(e.ExternalVersion is null ? "" : "@" + e.ExternalVersion)}",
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

    /// <summary>Lets the HTTP broker put the secret in URLs and bodies (loosening: callers must require human proof).</summary>
    public void SetAllowInBody(string name, bool allow) => Entry(name).AllowInBody = allow;

    public bool AllowsInBody(string name) => _payload.Secrets.TryGetValue(name, out var e) && e.AllowInBody;

    public IReadOnlyList<string> AllowedHostsOf(string name) => Entry(name).AllowedHosts;

    private static readonly TimeSpan RequestLifetime = TimeSpan.FromHours(1);

    private SecretEntry Entry(string name) =>
        _payload.Secrets.TryGetValue(name, out var e)
            ? e
            : throw new UnspokenException(
                $"Secret '{name}' not found. Ask the user to add it with 'unspoken set {name}' in their own terminal.",
                ExitCode.NotFound);

    /// <summary>A grant without a scope covers any use; a scoped grant only the exact command/request it was approved for.</summary>
    private bool HasGrant(string agent, string secret, string? scope = null) =>
        _payload.Grants.Any(g => Same(g.Agent, agent) && Same(g.Secret, secret) && g.Expires > DateTimeOffset.UtcNow &&
                                 (g.Scope is null || g.Scope == scope));

    private void PruneExpired()
    {
        var now = DateTimeOffset.UtcNow;
        _payload.Grants.RemoveAll(g => g.Expires <= now);
        _payload.Requests.RemoveAll(r => r.Created + RequestLifetime <= now);
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Patterns: "*" / name globs with * and ?, or "tag:&lt;name&gt;".</summary>
    internal static bool Matches(IEnumerable<string> patterns, SecretEntry e) => patterns.Any(p => PatternMatches(p, e.Name, e.Tags));

    internal static bool PatternMatches(string pattern, string name, IReadOnlyList<string> tags) =>
        pattern.StartsWith("tag:", StringComparison.OrdinalIgnoreCase)
            ? tags.Contains(pattern[4..], StringComparer.OrdinalIgnoreCase)
            : GlobMatches(pattern, name);

    private static bool GlobMatches(string pattern, string name)
    {
        var regex = "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*", StringComparison.Ordinal)
            .Replace("\\?", ".", StringComparison.Ordinal) + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(name, regex,
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(100));
    }
}
