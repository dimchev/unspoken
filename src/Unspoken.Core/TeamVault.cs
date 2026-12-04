using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Unspoken.Core;

/// <summary>A team this device belongs to (or asked to join). Stored inside the encrypted local vault.</summary>
public sealed class TeamLink
{
    public string Folder { get; set; } = "";
    public string TeamId { get; set; } = "";

    /// <summary>Hash of the first log entry, pinned at create/join time.</summary>
    public string Genesis { get; set; } = "";

    /// <summary>Last verified log position: the shared folder may only extend it, never roll it back.</summary>
    public int HeadSeq { get; set; }

    public string HeadHash { get; set; } = "";

    /// <summary>Highest verified team policy version (approval rules); older policy files are refused.</summary>
    public int PolicyVersion { get; set; }

    /// <summary>Join requested, not yet confirmed by an admin.</summary>
    public bool Pending { get; set; }

    /// <summary>The member name this device asked to join under (to re-file a lost request).</summary>
    public string? MemberName { get; set; }
}

/// <summary>This device's member keys (P-256 ECDSA for signing, P-256 ECDH for key wrapping), inside the local vault.</summary>
internal sealed class TeamIdentity
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public byte[] SignPrivate { get; set; } = [];
    public byte[] SignPublic { get; set; } = [];
    public byte[] AgreePrivate { get; set; } = [];
    public byte[] AgreePublic { get; set; } = [];
}

public sealed record TeamMemberInfo(string Id, string Name, bool Admin, bool You);

public sealed record TeamInfo(string Name, string Folder, string TeamId, bool Pending, int Epoch, IReadOnlyList<TeamMemberInfo> Members,
    string? Problem = null);

public sealed record TeamSecretInfo(string Name, string Writer, DateTimeOffset Updated, bool Generated, string? Description,
    IReadOnlyList<string> Tags, bool Deleted = false);

public sealed record TeamHistoryLine(int Seq, DateTimeOffset Ts, string By, string Action, string? Member, int Epoch);

public sealed record TeamJoinInfo(string Team, string Code, string MemberId, bool AlreadyMember);

public sealed record TeamPendingJoin(string MemberId, string Name, DateTimeOffset Requested);

public sealed record TeamSyncResult(bool Joined, bool StillPending, int Epoch, int Members, int Secrets, int Resealed, int Ignored,
    IReadOnlyList<string> Conflicts);

public sealed record TeamRemoveResult(string Member, int Epoch, IReadOnlyList<string> Exposed, IReadOnlyList<string> Rotated);

public sealed record TeamRepairResult(int OldHead, int NewHead, bool Diverged, IReadOnlyList<string> LostChanges, IReadOnlyList<string> MovedFiles,
    int? PolicyRolledBackTo);

/// <summary>
/// Shared team vault in a plain folder (SMB, OneDrive, Dropbox, git). Layout:
/// <c>log/000001.json</c> signed, hash-chained membership log; <c>keys/eNNNNNN-member.json</c> the epoch's team key
/// wrapped per member; <c>secrets/&lt;hmac&gt;.json</c> one signed, encrypted file per secret; <c>requests/</c> join requests.
/// Removing a member starts a new epoch whose key the removed member never receives.
/// </summary>
public static partial class TeamVault
{
    public const string SourceAuth = "member-key";
    private const string Label = "unspoken/team/v1";
    private const string Create = "create";
    private const string Add = "add";
    private const string RemoveType = "remove";
    private const int MaxFileBytes = 1 << 20;
    private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    // ---- Membership -----------------------------------------------------------------------

    /// <summary>Creates a team in an empty folder (or Hub team) with this device as the first admin.</summary>
    public static TeamInfo CreateTeam(SecretVault vault, string name, string folder, string? memberName = null)
    {
        SecretName.Validate(name);
        EnsureNameFree(vault, name);
        var store = TeamStores.Open(folder, vault);
        if (store.List(LogDir).Count > 0)
        {
            throw new UnspokenException($"{store.Location} already holds a team. Join it instead: unspoken team join \"{store.Location}\"", ExitCode.Usage);
        }

        var me = EnsureIdentity(vault);
        var teamId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var founder = MemberRecord(me, memberName, admin: true);
        AppendLog(store, new TeamLogEntry
        {
            Team = teamId, Seq = 1, Prev = "", Ts = DateTimeOffset.UtcNow, By = me.Id, Type = Create, TeamName = name, Member = founder, Epoch = 1,
        }, me);

        var key = RandomNumberGenerator.GetBytes(VaultCrypto.KeySize);
        try
        {
            WriteKeyFile(store, teamId, 1, founder, key, me);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        var state = LoadState(store, null);
        var link = new TeamLink { Folder = store.Location, TeamId = teamId, Genesis = state.Genesis };
        Pin(link, state);
        vault.SetTeam(name, link);
        return Info(name, link, state, me);
    }

    /// <summary>Asks to join the team in <paramref name="folder"/> (or Hub URL). The returned code must reach an admin out of band.</summary>
    public static TeamJoinInfo Join(SecretVault vault, string folder, string? localName = null, string? memberName = null)
    {
        var store = TeamStores.Open(folder, vault);
        var state = LoadState(store, null);
        var name = SecretName.Validate(localName ?? state.Name);
        if (vault.Teams.FirstOrDefault(t => t.Value.TeamId == state.TeamId) is { Key: { } existing })
        {
            throw new UnspokenException($"This vault already has that team as '{existing}'. Use: unspoken team sync {existing}", ExitCode.Usage);
        }

        EnsureNameFree(vault, name);
        var me = EnsureIdentity(vault);
        var record = state.Active.TryGetValue(me.Id, out var known) ? known : MemberRecord(me, memberName, admin: false);
        var link = new TeamLink
        {
            Folder = store.Location, TeamId = state.TeamId, Genesis = state.Genesis, Pending = known is null, MemberName = record.Name,
        };
        Pin(link, state);
        if (link.Pending)
        {
            store.Write(RequestPath(me.Id),
                Envelope(new TeamJoinRequest { Team = state.TeamId, Member = record, Ts = DateTimeOffset.UtcNow }, TeamJson.Default.TeamJoinRequest, me));
        }

        vault.SetTeam(name, link);
        return new TeamJoinInfo(name, ConfirmationCode(state.Genesis, record), me.Id, known is not null);
    }

    public static IReadOnlyList<TeamPendingJoin> PendingJoins(SecretVault vault, string team)
    {
        var (_, store, state, _) = Open(vault, team);
        return ReadRequests(store, state).Select(r => new TeamPendingJoin(r.Member!.Id, r.Member.Name, r.Ts)).ToList();
    }

    /// <summary>Admits a pending member after checking the confirmation code they read out. Only admins can do this.</summary>
    public static TeamMemberInfo Invite(SecretVault vault, string team, string member, string code, bool admin = false)
    {
        var (link, store, state, me) = Open(vault, team);
        RequireAdmin(state, me, team);
        var matches = ReadRequests(store, state).Where(r => Matches(r.Member!, member)).ToList();
        var request = matches.Count switch
        {
            0 => throw new UnspokenException($"No pending join request matches '{member}'. See: unspoken team requests {team}", ExitCode.NotFound),
            1 => matches[0],
            _ => throw new UnspokenException($"'{member}' matches {matches.Count} requests; use the member id.", ExitCode.Usage),
        };

        var candidate = request.Member!;
        if (!CodesEqual(code, ConfirmationCode(state.Genesis, candidate)))
        {
            throw new UnspokenException(
                $"The code doesn't match {candidate.Name}'s join request. Don't invite: the request (or the folder they joined) may have been " +
                "swapped. Ask them to read the code again from their own screen.", ExitCode.Denied);
        }

        var record = new TeamMemberRecord
        {
            Id = candidate.Id, Name = candidate.Name, SignKey = candidate.SignKey, AgreeKey = candidate.AgreeKey, Admin = admin,
        };
        var key = CurrentKey(store, state, me);
        try
        {
            AppendLog(store, NextEntry(state, me, Add, record, state.Epoch), me);
            WriteKeyFile(store, state.TeamId, state.Epoch, record, key, me);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        store.Delete(RequestPath(record.Id));
        Pin(link, LoadState(store, link));
        return new TeamMemberInfo(record.Id, record.Name, admin, false);
    }

    /// <summary>
    /// Removes a member and starts a new epoch: a fresh team key for the remaining members, and every secret re-sealed under it.
    /// The removed member keeps whatever they already saw, so the result lists those secrets for rotation.
    /// </summary>
    public static TeamRemoveResult Remove(SecretVault vault, string team, string member, bool rotateGenerated = false)
    {
        var (link, store, state, me) = Open(vault, team);
        RequireAdmin(state, me, team);
        var matches = state.Active.Values.Where(m => Matches(m, member)).ToList();
        var target = matches.Count switch
        {
            0 => throw new UnspokenException($"No member matches '{member}'. See: unspoken team members {team}", ExitCode.NotFound),
            1 => matches[0],
            _ => throw new UnspokenException($"'{member}' matches {matches.Count} members; use the member id.", ExitCode.Usage),
        };

        if (target.Id == me.Id)
        {
            throw new UnspokenException("You can't remove yourself. Ask another admin, or use 'unspoken team leave' on this device.", ExitCode.Usage);
        }

        if (target.Admin && state.Active.Values.Count(m => m.Admin) == 1)
        {
            throw new UnspokenException("That is the last admin.", ExitCode.Usage);
        }

        var oldKey = CurrentKey(store, state, me);
        var newKey = RandomNumberGenerator.GetBytes(VaultCrypto.KeySize);
        var exposed = new List<string>();
        var rotated = new List<string>();
        try
        {
            List<(string Path, TeamSecretFile File, TeamSecretData Data)> current;
            try
            {
                current = ReadAll(store, state, oldKey);
            }
            catch (TeamFileGatedException)
            {
                throw OnlyApprovers();
            }

            AppendLog(store, NextEntry(state, me, RemoveType, new TeamMemberRecord { Id = target.Id, Name = target.Name }, state.Epoch + 1), me);
            var next = LoadState(store, link);
            foreach (var m in next.Active.Values)
            {
                WriteKeyFile(store, next.TeamId, next.Epoch, m, newKey, me);
            }

            foreach (var (path, _, data) in current)
            {
                if (!data.Deleted)
                {
                    exposed.Add(data.Name);
                }

                if (rotateGenerated && data.Generated && !data.Deleted)
                {
                    data.Value = SecretGenerator.Generate(Math.Clamp(data.Value.Length, 16, 512), "alnum");
                    rotated.Add(data.Name);
                }

                var written = WriteSecret(store, next, newKey, data, me);
                if (!string.Equals(written, path, StringComparison.Ordinal))
                {
                    store.Delete(path);
                }
            }

            Pin(link, next);
            RefreshGate(store, next, newKey, LoadPolicy(store, next, link.PolicyVersion));
            return new TeamRemoveResult(target.Name, next.Epoch, exposed.Order(StringComparer.OrdinalIgnoreCase).ToList(), rotated);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldKey);
            CryptographicOperations.ZeroMemory(newKey);
        }
    }

    /// <summary>
    /// Verifies the folder against the pinned log, completes a pending join once an admin confirmed it, and re-seals this
    /// device's own entries that were written under an older epoch (e.g. while a removal was syncing).
    /// </summary>
    public static TeamSyncResult Sync(SecretVault vault, string team)
    {
        var link = Link(vault, team);
        var me = vault.TeamIdentity ?? throw NoIdentity();
        var store = TeamStores.Open(link.Folder, vault);
        var state = LoadState(store, link);
        if (!state.Active.ContainsKey(me.Id))
        {
            if (link.Pending)
            {
                // A sync conflict or an admin's cleanup may have dropped the request: file it again (same keys, same code).
                if (store.Read(RequestPath(me.Id), MaxFileBytes) is null)
                {
                    var record = MemberRecord(me, link.MemberName, admin: false);
                    store.Write(RequestPath(me.Id),
                        Envelope(new TeamJoinRequest { Team = state.TeamId, Member = record, Ts = DateTimeOffset.UtcNow }, TeamJson.Default.TeamJoinRequest, me));
                }

                Pin(link, state);
                return new TeamSyncResult(false, true, state.Epoch, state.Active.Count, 0, 0, 0, state.Conflicts);
            }

            throw new UnspokenException($"You were removed from team '{team}'. Remove it here with: unspoken team leave {team}", ExitCode.Denied);
        }

        var joined = link.Pending;
        link.Pending = false;
        var key = CurrentKey(store, state, me);
        int valid = 0, resealed = 0, ignored = 0;
        try
        {
            foreach (var path in SecretFiles(store))
            {
                try
                {
                    if (ReadValid(store, path, state, key) is not null)
                    {
                        valid++;
                    }
                    else if (TryResealOwn(path, store, state, key, me))
                    {
                        resealed++;
                        valid++;
                    }
                    else
                    {
                        ignored++;
                    }
                }
                catch (TeamFileGatedException)
                {
                    // Protected by the Hub until approved: nothing to verify or re-seal here.
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        link.PolicyVersion = LoadPolicy(store, state, link.PolicyVersion).Version;
        CleanupApprovals(store);
        Pin(link, state);
        return new TeamSyncResult(joined, false, state.Epoch, state.Active.Count, valid, resealed, ignored, state.Conflicts);
    }

    /// <summary>
    /// After a sync conflict (two admins changed membership at once): accepts the folder's verified log as the new head,
    /// moves conflicted copies out of log/, and reports this device's own changes that were lost so they can be redone.
    /// The caller must require human proof: this replaces the history the device had pinned.
    /// </summary>
    public static TeamRepairResult Repair(SecretVault vault, string team)
    {
        var link = Link(vault, team);
        var me = vault.TeamIdentity ?? throw NoIdentity();
        var store = TeamStores.Open(link.Folder, vault);
        var state = LoadState(store, link: null);
        if (state.TeamId != link.TeamId || state.Genesis != link.Genesis)
        {
            throw Corrupt("the folder now holds a different team than the one you joined");
        }

        var diverged = link.HeadSeq > state.HeadSeq || (link.HeadSeq > 0 && state.Hashes[link.HeadSeq - 1] != link.HeadHash);
        var lost = new List<string>();
        var moved = new List<string>();
        foreach (var name in state.Conflicts)
        {
            var path = $"{LogDir}/{name}";
            if (ReadEnvelope(store, path) is { } env && Parse(env.Body, TeamJson.Default.TeamLogEntry) is { } entry && entry.Team == state.TeamId &&
                entry.By == me.Id && Verify(me.SignPublic, env) && !state.Hashes.Contains(Convert.ToHexStringLower(SHA256.HashData(env.Body))))
            {
                lost.Add($"#{entry.Seq} {entry.Type} {entry.Member?.Name}");
            }

            if (store.Read(path, MaxFileBytes) is { } bytes)
            {
                store.Write($"log-conflicts/{name}", bytes);
            }

            store.Delete(path);
            moved.Add(name);
        }

        int? policyRolledBack = null;
        if (store.Read(PolicyPath, MaxFileBytes) is not null)
        {
            var policy = LoadPolicy(store, state, 0);
            if (policy.Version < link.PolicyVersion)
            {
                policyRolledBack = policy.Version;
            }

            link.PolicyVersion = policy.Version;
        }

        var oldHead = link.HeadSeq;
        Pin(link, state);
        return new TeamRepairResult(oldHead, state.HeadSeq, diverged, lost, moved, policyRolledBack);
    }

    /// <summary>Forgets the team on this device (local only; an admin still has to remove the member from the team).</summary>
    public static void Leave(SecretVault vault, string team)
    {
        var link = Link(vault, team);
        if (vault.TeamIdentity is { } me && link.Pending)
        {
            try
            {
                TeamStores.Open(link.Folder, vault).Delete(RequestPath(me.Id));
            }
            catch (UnspokenException)
            {
                // Leaving must work even if the folder or Hub is unreachable.
            }
        }

        vault.RemoveTeam(team);
    }

    public static IReadOnlyList<TeamInfo> List(SecretVault vault)
    {
        var result = new List<TeamInfo>();
        foreach (var (name, link) in vault.Teams.OrderBy(t => t.Key, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                result.Add(Info(name, link, LoadState(TeamStores.Open(link.Folder, vault), link), vault.TeamIdentity));
            }
            catch (UnspokenException ex)
            {
                result.Add(new TeamInfo(name, link.Folder, link.TeamId, link.Pending, 0, [], ex.Message));
            }
        }

        return result;
    }

    public static IReadOnlyList<TeamHistoryLine> History(SecretVault vault, string team)
    {
        var (_, _, state, _) = Open(vault, team, requireMember: false);
        return state.Log.Select(e => new TeamHistoryLine(e.Seq, e.Ts, state.Names.GetValueOrDefault(e.By, e.By), e.Type,
            e.Member is null ? null : state.Names.GetValueOrDefault(e.Member.Id, e.Member.Id), e.Epoch)).ToList();
    }

    // ---- Secrets --------------------------------------------------------------------------

    public static bool Exists(SecretVault vault, string team, string name)
    {
        var (_, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        try
        {
            return ReadLive(store, SecretPath(FileId(key, name)), state, key) is not null;
        }
        catch (TeamFileGatedException)
        {
            return true; // the Hub withholds it until team approval: it's there (and 'link' must work, as 'team secrets' says)
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Stores (or replaces) a team secret, signed by this device.</summary>
    public static void Put(SecretVault vault, string team, string name, string value, string? description = null,
        IReadOnlyList<string>? tags = null, bool generated = false)
    {
        SecretName.Validate(name);
        if (value.Length < SecretName.MinValueLength)
        {
            throw new UnspokenException(
                $"Secret values must be at least {SecretName.MinValueLength} characters (shorter values can't be reliably redacted).", ExitCode.Usage);
        }

        var (link, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        try
        {
            var existing = ReadLive(store, SecretPath(FileId(key, name)), state, key)?.Data;
            var data = new TeamSecretData
            {
                Name = existing?.Name ?? name,
                Value = value,
                Description = description ?? existing?.Description,
                Tags = (tags is { Count: > 0 } ? tags : existing?.Tags ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                Generated = generated,
            };
            WriteSecret(store, state, key, data, me);
            RaiseGate(store, LoadPolicy(store, state, link.PolicyVersion), FileId(key, name), data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        Pin(link, state);
    }

    /// <summary>Replaces the secret with a signed deletion record, so everyone can see who deleted it and when.</summary>
    public static bool Delete(SecretVault vault, string team, string name)
    {
        var (_, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        try
        {
            if (ReadLive(store, SecretPath(FileId(key, name)), state, key) is not { } current)
            {
                return false;
            }

            WriteSecret(store, state, key, new TeamSecretData
            {
                Name = current.Data.Name, Tags = current.Data.Tags, Description = current.Data.Description, Deleted = true,
            }, me);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Names and signed metadata (who wrote or deleted what, when). Never values.</summary>
    public static IReadOnlyList<TeamSecretInfo> Secrets(SecretVault vault, string team) => SecretsAndHidden(vault, team).Secrets;

    /// <summary>Like <see cref="Secrets"/>, plus how many protected secrets the Hub withholds from this device until approved.</summary>
    public static (IReadOnlyList<TeamSecretInfo> Secrets, int Hidden) SecretsAndHidden(SecretVault vault, string team)
    {
        var (_, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        var gated = new List<string>();
        try
        {
            var secrets = ReadAll(store, state, key, skipGated: true, gated)
                .Select(s => new TeamSecretInfo(s.Data.Name, state.Names.GetValueOrDefault(s.File.Writer, s.File.Writer), s.File.Ts,
                    s.Data.Generated, s.Data.Description, s.Data.Tags, s.Data.Deleted))
                .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
            return (secrets, gated.Count);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static ISecretSource OpenSource(SecretVault vault, string team)
    {
        var link = Link(vault, team);
        var me = vault.TeamIdentity ?? throw NoIdentity();
        return new TeamSource(team, TeamStores.Open(link.Folder, vault), new TeamLink
        {
            Folder = link.Folder, TeamId = link.TeamId, Genesis = link.Genesis, HeadSeq = link.HeadSeq, HeadHash = link.HeadHash, Pending = link.Pending,
            PolicyVersion = link.PolicyVersion,
        }, me);
    }

    private sealed class TeamSource(string team, ITeamStore store, TeamLink link, TeamIdentity me) : ISecretSource
    {
        public string GetSecret(string name, string? version)
        {
            var (state, key) = Prepare();
            try
            {
                TeamSecretData? found;
                try
                {
                    found = ReadLive(store, SecretPath(FileId(key, name)), state, key)?.Data;
                }
                catch (TeamFileGatedException)
                {
                    throw HubApprovalNeeded(team, store, link, state, key, me, name);
                }

                var data = found ?? throw new UnspokenException(
                    $"Secret '{name}' not found in the team vault (deleted, or its file failed verification).", ExitCode.NotFound);
                RequireTeamApproval(team, store, link, state, key, me, data);
                return data.Value;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        public IReadOnlyList<string> ListSecretNames()
        {
            var (state, key) = Prepare();
            try
            {
                return ReadAll(store, state, key, skipGated: true).Where(s => !s.Data.Deleted).Select(s => s.Data.Name).Order(StringComparer.OrdinalIgnoreCase).ToList();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private (TeamState, byte[]) Prepare()
        {
            var state = LoadState(store, link);
            if (!state.Active.ContainsKey(me.Id))
            {
                throw new UnspokenException(link.Pending
                    ? "Your join request is still waiting for an admin. After they confirm it, run: unspoken team sync"
                    : "This device is no longer a member of the team.", ExitCode.Denied);
            }

            return (state, CurrentKey(store, state, me));
        }
    }

    // ---- Confirmation code ----------------------------------------------------------------

    /// <summary>60-bit code binding the team (genesis) to the joiner's keys; compared by a human out of band.</summary>
    internal static string ConfirmationCode(string genesis, TeamMemberRecord m)
    {
        var hash = SHA256.HashData(Bytes(
            $"{Label}/join|{genesis}|{m.Id}|{Convert.ToBase64String(m.SignKey)}|{Convert.ToBase64String(m.AgreeKey)}"));
        var bits = BinaryPrimitives.ReadUInt64BigEndian(hash);
        var sb = new StringBuilder(14);
        for (var i = 0; i < 12; i++)
        {
            if (i is 4 or 8)
            {
                sb.Append('-');
            }

            sb.Append(CodeAlphabet[(int)(bits >> 59)]);
            bits <<= 5;
        }

        return sb.ToString();
    }

    private static bool CodesEqual(string typed, string expected)
    {
        var a = Bytes(new string(typed.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant());
        var b = Bytes(expected.Replace("-", "", StringComparison.Ordinal));
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    // ---- Log verification -----------------------------------------------------------------

    internal sealed class TeamState
    {
        public string TeamId { get; set; } = "";
        public string Name { get; set; } = "";
        public string Genesis { get; set; } = "";
        public int Epoch { get; set; }
        public int HeadSeq { get; set; }
        public string HeadHash { get; set; } = "";
        public Dictionary<string, TeamMemberRecord> Active { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> Names { get; } = new(StringComparer.Ordinal);
        public List<TeamLogEntry> Log { get; } = [];
        public List<string> Hashes { get; } = [];

        /// <summary>Unexpected files in log/ (e.g. "000005 (conflicted copy).json" from a sync tool).</summary>
        public List<string> Conflicts { get; } = [];
    }

    /// <summary>Replays and verifies the whole log. With a <paramref name="link"/>, also checks it extends the pinned head.</summary>
    internal static TeamState LoadState(ITeamStore store, TeamLink? link)
    {
        var files = store.List(LogDir);
        if (files.Count == 0)
        {
            throw new UnspokenException($"No team found at {store.Location} (empty or missing 'log'). Check the path, and that the folder finished syncing.",
                ExitCode.NotFound);
        }

        var numbered = new SortedDictionary<int, string>();
        var state = new TeamState();
        foreach (var file in files.Select(f => f.Name))
        {
            var stem = Path.GetFileNameWithoutExtension(file);
            if (stem.Length == 6 && int.TryParse(stem, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0)
            {
                numbered[n] = $"{LogDir}/{file}";
            }
            else
            {
                state.Conflicts.Add(file);
            }
        }

        foreach (var (seq, path) in numbered)
        {
            if (seq != state.HeadSeq + 1)
            {
                throw Corrupt($"log entry {state.HeadSeq + 1} is missing");
            }

            var env = ReadEnvelope(store, path) ?? throw Corrupt($"log entry {seq} is unreadable");
            var entry = Parse(env.Body, TeamJson.Default.TeamLogEntry) ?? throw Corrupt($"log entry {seq} is unreadable");
            Apply(state, entry, env, seq);
        }

        if (state.HeadSeq == 0)
        {
            throw new UnspokenException($"No team found at {store.Location} (the log is empty).", ExitCode.NotFound);
        }

        if (link is not null)
        {
            if (!string.Equals(state.TeamId, link.TeamId, StringComparison.Ordinal) || !string.Equals(state.Genesis, link.Genesis, StringComparison.Ordinal))
            {
                throw Corrupt("the folder now holds a different team than the one you joined");
            }

            if (link.HeadSeq > state.HeadSeq || (link.HeadSeq > 0 && !string.Equals(state.Hashes[link.HeadSeq - 1], link.HeadHash, StringComparison.Ordinal)))
            {
                throw Corrupt($"the membership log was rolled back or rewritten (this device already verified entry {link.HeadSeq})");
            }
        }

        return state;
    }

    private static void Apply(TeamState state, TeamLogEntry entry, SignedEnvelope env, int seq)
    {
        if (entry.Seq != seq)
        {
            throw Corrupt($"log entry {seq} has the wrong sequence number");
        }

        var member = entry.Member ?? throw Corrupt($"log entry {seq} names no member");
        if (seq == 1)
        {
            if (entry.Type != Create || !member.Admin || entry.By != member.Id || entry.Prev.Length != 0 || entry.Epoch != 1 ||
                entry.Team.Length == 0 || !ValidMember(member) || !Verify(member.SignKey, env))
            {
                throw Corrupt("the first log entry is not a valid, self-signed team creation");
            }

            state.TeamId = entry.Team;
            state.Name = entry.TeamName ?? "team";
            state.Epoch = 1;
            state.Active[member.Id] = member;
        }
        else
        {
            if (!string.Equals(entry.Team, state.TeamId, StringComparison.Ordinal) || !string.Equals(entry.Prev, state.HeadHash, StringComparison.Ordinal))
            {
                throw Corrupt($"log entry {seq} doesn't continue the hash chain");
            }

            if (!state.Active.TryGetValue(entry.By, out var by) || !by.Admin || !Verify(by.SignKey, env))
            {
                throw Corrupt($"log entry {seq} isn't signed by a current admin");
            }

            switch (entry.Type)
            {
                case Add when ValidMember(member) && !state.Active.ContainsKey(member.Id) && entry.Epoch == state.Epoch:
                    state.Active[member.Id] = member;
                    break;
                case RemoveType when state.Active.ContainsKey(member.Id) && entry.Epoch == state.Epoch + 1:
                    state.Active.Remove(member.Id);
                    if (!state.Active.Values.Any(m => m.Admin))
                    {
                        throw Corrupt($"log entry {seq} removes the last admin");
                    }

                    state.Epoch = entry.Epoch;
                    break;
                default:
                    throw Corrupt($"log entry {seq} is not a valid '{entry.Type}' change");
            }
        }

        if (entry.Type != RemoveType)
        {
            state.Names[member.Id] = member.Name;
        }

        var hash = Convert.ToHexStringLower(SHA256.HashData(env.Body));
        if (seq == 1)
        {
            state.Genesis = hash;
        }

        state.Log.Add(entry);
        state.Hashes.Add(hash);
        state.HeadSeq = seq;
        state.HeadHash = hash;
    }

    private static bool ValidMember(TeamMemberRecord m)
    {
        if (m.Name.Length is 0 or > 64 || m.Name.Any(char.IsControl) || m.Id != MemberId(m.SignKey))
        {
            return false;
        }

        try
        {
            using var sign = ECDsa.Create();
            sign.ImportSubjectPublicKeyInfo(m.SignKey, out _);
            using var agree = ECDiffieHellman.Create();
            agree.ImportSubjectPublicKeyInfo(m.AgreeKey, out _);
            return sign.KeySize == 256 && agree.KeySize == 256;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    // ---- Keys -----------------------------------------------------------------------------

    private static void WriteKeyFile(ITeamStore store, string teamId, int epoch, TeamMemberRecord to, byte[] key, TeamIdentity me)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var recipient = ECDiffieHellman.Create();
        recipient.ImportSubjectPublicKeyInfo(to.AgreeKey, out _);
        using var recipientKey = recipient.PublicKey;
        var kek = ephemeral.DeriveKeyFromHash(recipientKey, HashAlgorithmName.SHA256, Bytes($"{Label}/wrap"), Bytes($"|{teamId}|{epoch}|{to.Id}"));
        try
        {
            var body = new TeamKeyFile
            {
                Team = teamId, Epoch = epoch, Member = to.Id, By = me.Id, Ephemeral = ephemeral.ExportSubjectPublicKeyInfo(),
                Key = SealedModel.From(VaultCrypto.Seal(kek, key, Aad("key", teamId, epoch, to.Id))),
            };
            store.Write(KeyPath(epoch, to.Id), Envelope(body, TeamJson.Default.TeamKeyFile, me));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>The current epoch's team key, from a key file signed by a current admin.</summary>
    private static byte[] CurrentKey(ITeamStore store, TeamState state, TeamIdentity me) =>
        UnwrapKey(store, state.TeamId, state.Epoch, me,
            by => state.Active.TryGetValue(by, out var m) && m.Admin ? m.SignKey : null)
        ?? throw new UnspokenException(
            "No valid team key for this device yet. If you just joined, wait for the folder to sync and run 'unspoken team sync'.", ExitCode.Denied);

    /// <param name="signer">Public key of a trusted signer, or null to skip the signer check (only for re-sealing own entries).</param>
    private static byte[]? UnwrapKey(ITeamStore store, string teamId, int epoch, TeamIdentity me, Func<string, byte[]?>? signer)
    {
        if (ReadEnvelope(store, KeyPath(epoch, me.Id)) is not { } env || Parse(env.Body, TeamJson.Default.TeamKeyFile) is not { } body ||
            body.Team != teamId || body.Epoch != epoch || body.Member != me.Id)
        {
            return null;
        }

        if (signer is not null && (signer(body.By) is not { } spki || !Verify(spki, env)))
        {
            return null;
        }

        byte[]? kek = null;
        try
        {
            using var mine = ECDiffieHellman.Create();
            mine.ImportPkcs8PrivateKey(me.AgreePrivate, out _);
            using var ephemeral = ECDiffieHellman.Create();
            ephemeral.ImportSubjectPublicKeyInfo(body.Ephemeral, out _);
            using var ephemeralKey = ephemeral.PublicKey;
            kek = mine.DeriveKeyFromHash(ephemeralKey, HashAlgorithmName.SHA256, Bytes($"{Label}/wrap"), Bytes($"|{teamId}|{epoch}|{me.Id}"));
            return VaultCrypto.Open(kek, body.Key.ToSealed(), Aad("key", teamId, epoch, me.Id));
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            if (kek is not null)
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
    }

    // ---- Secret files ---------------------------------------------------------------------

    /// <summary>File name: HMAC of the lower-cased name under the epoch key, so the folder doesn't reveal secret names.</summary>
    private static string FileId(byte[] key, string name) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, Bytes($"{Label}/name|{name.ToLowerInvariant()}")))[..32];

    private static byte[] SecretKey(byte[] key) => HMACSHA256.HashData(key, Bytes($"{Label}/secret-key"));

    private static string WriteSecret(ITeamStore store, TeamState state, byte[] key, TeamSecretData data, TeamIdentity me)
    {
        var id = FileId(key, data.Name);
        var encKey = SecretKey(key);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(data, TeamJson.Default.TeamSecretData);
        try
        {
            var body = new TeamSecretFile
            {
                Team = state.TeamId, Epoch = state.Epoch, Id = id, Writer = me.Id, Ts = DateTimeOffset.UtcNow,
                Data = SealedModel.From(VaultCrypto.Seal(encKey, plaintext, Aad("secret", state.TeamId, state.Epoch, id))),
            };
            var path = SecretPath(id);
            store.Write(path, Envelope(body, TeamJson.Default.TeamSecretFile, me));
            return path;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(encKey);
        }
    }

    private static IEnumerable<string> SecretFiles(ITeamStore store) => store.List("secrets").Select(e => $"secrets/{e.Name}");

    private static List<(string Path, TeamSecretFile File, TeamSecretData Data)> ReadAll(ITeamStore store, TeamState state, byte[] key,
        bool skipGated = false, List<string>? gated = null)
    {
        var result = new List<(string, TeamSecretFile, TeamSecretData)>();
        foreach (var path in SecretFiles(store))
        {
            (TeamSecretFile File, TeamSecretData Data)? s;
            try
            {
                s = ReadValid(store, path, state, key);
            }
            catch (TeamFileGatedException) when (skipGated)
            {
                gated?.Add(path);
                continue;
            }

            if (s is { } valid)
            {
                result.Add((path, valid.File, valid.Data));
            }
        }

        return result;
    }

    /// <summary>Current epoch, signed by a current member, decrypts, and the name matches the file name. Otherwise null.</summary>
    private static (TeamSecretFile File, TeamSecretData Data)? ReadLive(ITeamStore store, string path, TeamState state, byte[] key) =>
        ReadValid(store, path, state, key) is { Data.Deleted: false } s ? s : null;

    private static (TeamSecretFile File, TeamSecretData Data)? ReadValid(ITeamStore store, string path, TeamState state, byte[] key)
    {
        if (ReadEnvelope(store, path) is not { } env || Parse(env.Body, TeamJson.Default.TeamSecretFile) is not { } file ||
            file.Team != state.TeamId || file.Epoch != state.Epoch || file.Id != Path.GetFileNameWithoutExtension(path) ||
            !state.Active.TryGetValue(file.Writer, out var writer) || !Verify(writer.SignKey, env))
        {
            return null;
        }

        return Decrypt(file, key) is { } data && FileId(key, data.Name) == file.Id ? (file, data) : null;
    }

    private static TeamSecretData? Decrypt(TeamSecretFile file, byte[] key)
    {
        var encKey = SecretKey(key);
        byte[]? plaintext = null;
        try
        {
            plaintext = VaultCrypto.Open(encKey, file.Data.ToSealed(), Aad("secret", file.Team, file.Epoch, file.Id));
            return Parse(plaintext, TeamJson.Default.TeamSecretData);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encKey);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    /// <summary>Moves this device's own entry from an older epoch to the current one, unless a newer current entry exists.</summary>
    private static bool TryResealOwn(string path, ITeamStore store, TeamState state, byte[] key, TeamIdentity me)
    {
        if (ReadEnvelope(store, path) is not { } env || Parse(env.Body, TeamJson.Default.TeamSecretFile) is not { } file ||
            file.Team != state.TeamId || file.Epoch >= state.Epoch || file.Writer != me.Id || !Verify(me.SignPublic, env))
        {
            return false;
        }

        var oldKey = UnwrapKey(store, state.TeamId, file.Epoch, me, signer: null);
        if (oldKey is null)
        {
            return false;
        }

        try
        {
            if (Decrypt(file, oldKey) is not { } data || FileId(oldKey, data.Name) != file.Id)
            {
                return false;
            }

            var current = ReadValid(store, SecretPath(FileId(key, data.Name)), state, key);
            if (current is null || current.Value.File.Ts < file.Ts)
            {
                WriteSecret(store, state, key, data, me);
            }

            store.Delete(path);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldKey);
        }
    }

    // ---- Helpers --------------------------------------------------------------------------

    internal static string MemberId(byte[] signPublic) => Convert.ToHexStringLower(SHA256.HashData(signPublic))[..24];

    private static TeamIdentity EnsureIdentity(SecretVault vault)
    {
        if (vault.TeamIdentity is { } existing)
        {
            return existing;
        }

        using var sign = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var agree = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var signPublic = sign.ExportSubjectPublicKeyInfo();
        var identity = new TeamIdentity
        {
            Id = MemberId(signPublic),
            Name = CleanName($"{Environment.UserName}@{Environment.MachineName}"),
            SignPrivate = sign.ExportPkcs8PrivateKey(),
            SignPublic = signPublic,
            AgreePrivate = agree.ExportPkcs8PrivateKey(),
            AgreePublic = agree.ExportSubjectPublicKeyInfo(),
        };
        vault.TeamIdentity = identity;
        return identity;
    }

    private static TeamMemberRecord MemberRecord(TeamIdentity me, string? name, bool admin) => new()
    {
        Id = me.Id, Name = name is null ? me.Name : CleanName(name), SignKey = me.SignPublic, AgreeKey = me.AgreePublic, Admin = admin,
    };

    private static string CleanName(string raw)
    {
        var name = new string(raw.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return name.Length is > 0 and <= 64
            ? name
            : throw new UnspokenException("Member names must be 1-64 printable characters.", ExitCode.Usage);
    }

    private static bool Matches(TeamMemberRecord m, string query) =>
        string.Equals(m.Name, query, StringComparison.OrdinalIgnoreCase) ||
        (query.Length >= 6 && m.Id.StartsWith(query, StringComparison.OrdinalIgnoreCase));

    private static TeamLogEntry NextEntry(TeamState state, TeamIdentity me, string type, TeamMemberRecord member, int epoch) => new()
    {
        Team = state.TeamId, Seq = state.HeadSeq + 1, Prev = state.HeadHash, Ts = DateTimeOffset.UtcNow, By = me.Id, Type = type,
        Member = member, Epoch = epoch,
    };

    private static List<TeamJoinRequest> ReadRequests(ITeamStore store, TeamState state)
    {
        var result = new List<TeamJoinRequest>();
        foreach (var entry in store.List("requests"))
        {
            if (ReadEnvelope(store, $"requests/{entry.Name}") is { } env && Parse(env.Body, TeamJson.Default.TeamJoinRequest) is { Member: { } m } request &&
                request.Team == state.TeamId && !m.Admin && ValidMember(m) && Verify(m.SignKey, env) && !state.Active.ContainsKey(m.Id))
            {
                result.Add(request);
            }
        }

        return result.OrderBy(r => r.Ts).ToList();
    }

    private static (TeamLink Link, ITeamStore Store, TeamState State, TeamIdentity Me) Open(SecretVault vault, string team, bool requireMember = true)
    {
        var link = Link(vault, team);
        var me = vault.TeamIdentity ?? throw NoIdentity();
        var store = TeamStores.Open(link.Folder, vault);
        var state = LoadState(store, link);
        if (requireMember && !state.Active.ContainsKey(me.Id))
        {
            throw new UnspokenException(link.Pending
                ? $"Your join request for '{team}' is still waiting. Read your code to a team admin; then run: unspoken team sync {team}"
                : $"This device is no longer a member of team '{team}'.", ExitCode.Denied);
        }

        return (link, store, state, me);
    }

    private static TeamLink Link(SecretVault vault, string team) =>
        vault.Teams.TryGetValue(team, out var link)
            ? link
            : throw new UnspokenException($"No team '{team}'. See: unspoken team list", ExitCode.NotFound);

    private static void RequireAdmin(TeamState state, TeamIdentity me, string team)
    {
        if (!state.Active.TryGetValue(me.Id, out var m) || !m.Admin)
        {
            throw new UnspokenException($"Only an admin of '{team}' can change its members.", ExitCode.Denied);
        }
    }

    private static void EnsureNameFree(SecretVault vault, string name)
    {
        if (vault.Teams.ContainsKey(name) || vault.Sources.ContainsKey(name))
        {
            throw new UnspokenException($"'{name}' is already used by a team or source here. Pick another local name (--name).", ExitCode.Usage);
        }
    }

    private static void Pin(TeamLink link, TeamState state)
    {
        link.HeadSeq = state.HeadSeq;
        link.HeadHash = state.HeadHash;
    }

    private static TeamInfo Info(string name, TeamLink link, TeamState state, TeamIdentity? me) =>
        new(name, link.Folder, link.TeamId, link.Pending, state.Epoch,
            state.Active.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
                .Select(m => new TeamMemberInfo(m.Id, m.Name, m.Admin, m.Id == me?.Id)).ToList(),
            state.Conflicts.Count > 0 ? $"unexpected files in log/ (sync conflict?): {string.Join(", ", state.Conflicts)}" : null);

    private static void AppendLog(ITeamStore store, TeamLogEntry entry, TeamIdentity me)
    {
        if (!store.TryCreate(LogPath(entry.Seq), Envelope(entry, TeamJson.Default.TeamLogEntry, me)))
        {
            throw new UnspokenException("Someone else changed the team at the same time. Run 'unspoken team sync' and try again.");
        }
    }

    private static byte[] Envelope<T>(T body, JsonTypeInfo<T> type, TeamIdentity me)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, type);
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(me.SignPrivate, out _);
        return JsonSerializer.SerializeToUtf8Bytes(new SignedEnvelope { Body = bytes, Sig = key.SignData(bytes, HashAlgorithmName.SHA256) },
            TeamJson.Default.SignedEnvelope);
    }

    private static bool Verify(byte[] signPublic, SignedEnvelope env)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(signPublic, out _);
            return key.VerifyData(env.Body, env.Sig, HashAlgorithmName.SHA256);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static SignedEnvelope? ReadEnvelope(ITeamStore store, string path) =>
        store.Read(path, MaxFileBytes) is { } bytes ? Parse(bytes, TeamJson.Default.SignedEnvelope) : null;

    private static T? Parse<T>(ReadOnlySpan<byte> json, JsonTypeInfo<T> type) where T : class
    {
        try
        {
            return JsonSerializer.Deserialize(json, type);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static UnspokenException Corrupt(string what) =>
        new($"Team folder failed verification: {what}. Don't use it until an admin has checked it ('unspoken team history <team>').");

    private static UnspokenException NoIdentity() => new("This vault has no team identity yet. Create or join a team first.", ExitCode.NotFound);

    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    private static byte[] Aad(string kind, string teamId, int epoch, string id) => Bytes($"{Label}/{kind}|{teamId}|{epoch}|{id}");

    private const string LogDir = "log";

    private static string LogPath(int seq) => $"{LogDir}/{seq.ToString("D6", CultureInfo.InvariantCulture)}.json";

    private static string KeyPath(int epoch, string member) => $"keys/e{epoch.ToString("D6", CultureInfo.InvariantCulture)}-{member}.json";

    private static string SecretPath(string id) => $"secrets/{id}.json";

    private static string RequestPath(string member) => $"requests/{member}.json";
}

internal sealed class SignedEnvelope
{
    public byte[] Body { get; set; } = [];
    public byte[] Sig { get; set; } = [];
}

internal sealed class TeamMemberRecord
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public byte[] SignKey { get; set; } = [];
    public byte[] AgreeKey { get; set; } = [];
    public bool Admin { get; set; }
}

internal sealed class TeamLogEntry
{
    public string Team { get; set; } = "";
    public int Seq { get; set; }
    public string Prev { get; set; } = "";
    public DateTimeOffset Ts { get; set; }
    public string By { get; set; } = "";
    public string Type { get; set; } = "";
    public string? TeamName { get; set; }
    public TeamMemberRecord? Member { get; set; }
    public int Epoch { get; set; }
}

internal sealed class TeamKeyFile
{
    public string Team { get; set; } = "";
    public int Epoch { get; set; }
    public string Member { get; set; } = "";
    public string By { get; set; } = "";
    public byte[] Ephemeral { get; set; } = [];
    public SealedModel Key { get; set; } = new();
}

internal sealed class TeamSecretFile
{
    public string Team { get; set; } = "";
    public int Epoch { get; set; }
    public string Id { get; set; } = "";
    public string Writer { get; set; } = "";
    public DateTimeOffset Ts { get; set; }
    public SealedModel Data { get; set; } = new();
}

internal sealed class TeamSecretData
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
    public string? Description { get; set; }
    public List<string> Tags { get; set; } = [];
    public bool Generated { get; set; }

    /// <summary>Signed deletion record: the name stays, the value is gone.</summary>
    public bool Deleted { get; set; }
}

internal sealed class TeamJoinRequest
{
    public string Team { get; set; } = "";
    public TeamMemberRecord? Member { get; set; }
    public DateTimeOffset Ts { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = false, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(SignedEnvelope))]
[JsonSerializable(typeof(TeamLogEntry))]
[JsonSerializable(typeof(TeamKeyFile))]
[JsonSerializable(typeof(TeamSecretFile))]
[JsonSerializable(typeof(TeamSecretData))]
[JsonSerializable(typeof(TeamJoinRequest))]
[JsonSerializable(typeof(TeamPolicyFile))]
[JsonSerializable(typeof(TeamApprovalRequest))]
[JsonSerializable(typeof(TeamApprovalData))]
[JsonSerializable(typeof(TeamApprovalVote))]
[JsonSerializable(typeof(TeamGateFile))]
internal partial class TeamJson : JsonSerializerContext;
