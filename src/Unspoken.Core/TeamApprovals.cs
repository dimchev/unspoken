using System.Security.Cryptography;
using System.Text.Json;

namespace Unspoken.Core;

public sealed record TeamRule(string Pattern, int Approvals);

public enum TeamApprovalState
{
    Pending,
    Approved,
    Gone,
}

public sealed record TeamApprovalInfo(string Id, string Member, string Secret, DateTimeOffset Requested, int Votes, int Required, bool Yours,
    bool Approved, bool VotedByYou);

/// <summary>
/// Team approvals ("2 of N admins for tag:prod"), a Hub feature: rules live in an admin-signed <c>policy.json</c>; a member's
/// device files a signed, encrypted request in <c>approvals/</c>, and admins add signed votes. The requester's own device enforces
/// this: it stops agents on member devices, not a member who modifies Unspoken itself.
/// </summary>
public static partial class TeamVault
{
    private static readonly TimeSpan PendingLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan MaxGrant = TimeSpan.FromDays(7);
    private const int MaxApprovals = 9;

    public static IReadOnlyList<TeamRule> Rules(SecretVault vault, string team)
    {
        var (link, store, state, _) = Open(vault, team);
        return LoadPolicy(store, state, link.PolicyVersion).Rules.Select(r => new TeamRule(r.Pattern, r.Approvals)).ToList();
    }

    /// <summary>True if the change would lower or drop an existing requirement (callers then need human proof).</summary>
    public static bool IsLoosening(SecretVault vault, string team, string pattern, int approvals)
    {
        var existing = Rules(vault, team).FirstOrDefault(r => string.Equals(r.Pattern, pattern, StringComparison.OrdinalIgnoreCase));
        return existing is not null && approvals < existing.Approvals;
    }

    /// <summary>Sets how many admins must approve each use of matching secrets (0 removes the rule). Admins of Hub teams only.</summary>
    public static void SetRule(SecretVault vault, string team, string pattern, int approvals)
    {
        if (approvals is < 0 or > MaxApprovals)
        {
            throw new UnspokenException($"Approvals must be between 0 and {MaxApprovals}.", ExitCode.Usage);
        }

        if (pattern.Length == 0 || pattern.Any(char.IsControl))
        {
            throw new UnspokenException("Invalid pattern.", ExitCode.Usage);
        }
        var (link, store, state, me) = Open(vault, team);
        RequireAdmin(state, me, team);
        if (approvals > 0 && store is FolderTeamStore)
        {
            throw new UnspokenException(
                $"Team approval rules are an Unspoken Hub feature. '{team}' is a shared-folder team: it can share secrets, but approvals, " +
                "single sign-on and central audit need a team hosted on a Hub (unspoken hub login <url>, then unspoken team create <name> <hub-url>/<team>).",
                ExitCode.Usage);
        }

        var admins = state.Active.Values.Count(m => m.Admin);
        if (approvals > admins)
        {
            throw new UnspokenException($"Team '{team}' has only {admins} admin(s); it can't require {approvals} approvals.", ExitCode.Usage);
        }

        var policy = LoadPolicy(store, state, link.PolicyVersion);
        var rules = policy.Rules.Where(r => !string.Equals(r.Pattern, pattern, StringComparison.OrdinalIgnoreCase)).ToList();
        if (approvals > 0)
        {
            rules.Add(new TeamPolicyRule { Pattern = pattern, Approvals = approvals });
        }

        var next = new TeamPolicyFile { Team = state.TeamId, Version = policy.Version + 1, By = me.Id, Ts = DateTimeOffset.UtcNow, Rules = rules };
        var key = CurrentKey(store, state, me);
        try
        {
            // Gate first: if the Hub refuses it, the rules stay as they were.
            RefreshGate(store, state, key, next);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        store.Write(PolicyPath, Envelope(next, TeamJson.Default.TeamPolicyFile, me));
        link.PolicyVersion = next.Version;
        Pin(link, state);
    }

    public static IReadOnlyList<TeamApprovalInfo> Approvals(SecretVault vault, string team)
    {
        var (link, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        try
        {
            var policy = LoadPolicy(store, state, link.PolicyVersion);
            var now = DateTimeOffset.UtcNow;
            return ReadRequests(store, state, key)
                .Select(r =>
                {
                    var votes = ValidVotes(store, state, r, now);
                    var required = Need(policy, r);
                    return new TeamApprovalInfo(r.Request.Id, state.Names.GetValueOrDefault(r.Request.Member, r.Request.Member), r.Data.Secret,
                        r.Request.Ts, votes.Count, required, r.Request.Member == me.Id, required > 0 && votes.Count >= required, votes.Contains(me.Id));
                })
                .Where(i => i.Approved || now - i.Requested < PendingLifetime)
                .OrderBy(i => i.Requested)
                .ToList();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Adds this admin's signed vote. Nobody can approve their own request.</summary>
    public static TeamApprovalInfo Approve(SecretVault vault, string team, string id, TimeSpan duration)
    {
        var (link, store, state, me) = Open(vault, team);
        RequireAdmin(state, me, team);
        var key = CurrentKey(store, state, me);
        try
        {
            var request = ReadRequests(store, state, key).FirstOrDefault(r => string.Equals(r.Request.Id, id, StringComparison.OrdinalIgnoreCase))
                          ?? throw new UnspokenException($"No team approval request '{id}'. See: unspoken team approvals {team}", ExitCode.NotFound);
            if (request.Request.Member == me.Id)
            {
                throw new UnspokenException("You can't approve your own request; another admin has to.", ExitCode.Denied);
            }

            if (DateTimeOffset.UtcNow - request.Request.Ts >= PendingLifetime)
            {
                throw new UnspokenException("That request has expired. The agent can simply retry to file a new one.", ExitCode.NotFound);
            }

            var now = DateTimeOffset.UtcNow;
            var vote = new TeamApprovalVote
            {
                Team = state.TeamId, Id = request.Request.Id, RequestHash = request.Hash, Voter = me.Id, Ts = now,
                Until = now + (duration > MaxGrant ? MaxGrant : duration),
            };
            store.Write(VotePath(request.Request.Id, me.Id), Envelope(vote, TeamJson.Default.TeamApprovalVote, me));
            var votes = ValidVotes(store, state, request, now).Count;
            var required = Need(LoadPolicy(store, state, link.PolicyVersion), request);
            return new TeamApprovalInfo(request.Request.Id, state.Names.GetValueOrDefault(request.Request.Member, request.Request.Member),
                request.Data.Secret, request.Request.Ts, votes, required, false, votes >= required, true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Withdraws a request and its votes (tightening: any member).</summary>
    public static bool DenyRequest(SecretVault vault, string team, string id)
    {
        var (_, store, _, _) = Open(vault, team);
        if (!ApprovalIdRegex().IsMatch(id) || store.Read(RequestFile(id), MaxFileBytes) is null)
        {
            return false;
        }

        foreach (var file in store.List(ApprovalDir).Where(f => f.Name.StartsWith(id.ToUpperInvariant() + ".", StringComparison.Ordinal)))
        {
            store.Delete($"{ApprovalDir}/{file.Name}");
        }

        return true;
    }

    /// <summary>Throws ApprovalRequired (filing a request once) unless enough admins approved this device's use of the secret.</summary>
    private static void RequireTeamApproval(string team, ITeamStore store, TeamLink link, TeamState state, byte[] key, TeamIdentity me,
        TeamSecretData data)
    {
        var policy = LoadPolicy(store, state, link.PolicyVersion);
        var required = Required(policy, data.Name, data.Tags);
        if (required == 0)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var mine = ReadRequests(store, state, key)
            .Where(r => r.Request.Member == me.Id && string.Equals(r.Data.Secret, data.Name, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (mine.Any(r => ValidVotes(store, state, r, now).Count >= required))
        {
            return;
        }

        var pending = mine.Where(r => now - r.Request.Ts < PendingLifetime).OrderByDescending(r => r.Request.Ts).FirstOrDefault();
        var id = pending?.Request.Id ?? FileRequest(store, state, key, me, data.Name);
        throw new TeamApprovalRequiredException(
            $"Team approval required: {required} admin(s) of the team must approve each use of '{data.Name}'. " +
            $"Ask a team admin to run 'unspoken team approve <team> {id}' in their own terminal, then retry.", team, id);
    }

    /// <summary>The Hub withheld the secret's file: file (or reuse) a request; the Hub releases the file once its approvers voted.</summary>
    private static UnspokenException HubApprovalNeeded(string team, ITeamStore store, TeamLink link, TeamState state, byte[] key, TeamIdentity me,
        string name)
    {
        var fileId = FileId(key, name);
        var policy = LoadPolicy(store, state, link.PolicyVersion);
        var now = DateTimeOffset.UtcNow;
        var mine = ReadRequests(store, state, key)
            .Where(r => r.Request.Member == me.Id && r.Request.File == fileId)
            .ToList();
        if (mine.Any(r => ValidVotes(store, state, r, now).Count >= Need(policy, r)))
        {
            return new UnspokenException(
                $"Team admins approved '{name}', but the Hub hasn't released it: it only counts votes from its approvers. " +
                "Ask the Hub operator to add those admins: unspoken-hub team approver add <team> <principal>", ExitCode.Denied);
        }

        var required = Math.Max(1, ReadGate(store).GetValueOrDefault(fileId));
        var pending = mine.Where(r => now - r.Request.Ts < PendingLifetime).OrderByDescending(r => r.Request.Ts).FirstOrDefault();
        var id = pending?.Request.Id ?? FileRequest(store, state, key, me, name);
        return new TeamApprovalRequiredException(
            $"Team approval required: {required} approver(s) of the team must approve each use of '{name}'. " +
            $"Ask a team admin to run 'unspoken team approve <team> {id}' in their own terminal, then retry.", team, id);
    }

    /// <summary>For waiting callers: has request <paramref name="id"/> collected enough votes, or is it gone?</summary>
    public static TeamApprovalState ApprovalState(SecretVault vault, string team, string id)
    {
        var (link, store, state, me) = Open(vault, team);
        var key = CurrentKey(store, state, me);
        try
        {
            var request = ReadRequests(store, state, key).FirstOrDefault(r => string.Equals(r.Request.Id, id, StringComparison.OrdinalIgnoreCase));
            if (request is null)
            {
                return TeamApprovalState.Gone;
            }

            var now = DateTimeOffset.UtcNow;
            var required = Need(LoadPolicy(store, state, link.PolicyVersion), request);
            return ValidVotes(store, state, request, now).Count >= required ? TeamApprovalState.Approved
                : now - request.Request.Ts < PendingLifetime ? TeamApprovalState.Pending
                : TeamApprovalState.Gone;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static string FileRequest(ITeamStore store, TeamState state, byte[] key, TeamIdentity me, string secret)
    {
        var id = RandomNumberGenerator.GetString(CodeAlphabet, 6);
        var encKey = ApprovalKey(key);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new TeamApprovalData { Secret = secret }, TeamJson.Default.TeamApprovalData);
        try
        {
            var request = new TeamApprovalRequest
            {
                Team = state.TeamId, Epoch = state.Epoch, Id = id, Member = me.Id, Ts = DateTimeOffset.UtcNow, File = FileId(key, secret),
                Data = SealedModel.From(VaultCrypto.Seal(encKey, plaintext, Aad("approval", state.TeamId, state.Epoch, id))),
            };
            store.Write(RequestFile(id), Envelope(request, TeamJson.Default.TeamApprovalRequest, me));
            return id;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(encKey);
        }
    }

    private sealed record VerifiedRequest(TeamApprovalRequest Request, TeamApprovalData Data, string Hash, IReadOnlyList<string> Tags, int Floor);

    /// <summary>Requests of the current epoch, signed by a current member, that decrypt.</summary>
    private static List<VerifiedRequest> ReadRequests(ITeamStore store, TeamState state, byte[] key)
    {
        var result = new List<VerifiedRequest>();
        var encKey = ApprovalKey(key);
        var gate = ReadGate(store);
        try
        {
            foreach (var path in store.List(ApprovalDir).Where(f => f.Name.EndsWith(".req.json", StringComparison.Ordinal))
                         .Select(f => $"{ApprovalDir}/{f.Name}"))
            {
                if (ReadEnvelope(store, path) is not { } env || Parse(env.Body, TeamJson.Default.TeamApprovalRequest) is not { } request ||
                    request.Team != state.TeamId || request.Epoch != state.Epoch || !path.EndsWith(request.Id + ".req.json", StringComparison.Ordinal) ||
                    !state.Active.TryGetValue(request.Member, out var member) || !Verify(member.SignKey, env))
                {
                    continue;
                }

                byte[]? plaintext = null;
                try
                {
                    plaintext = VaultCrypto.Open(encKey, request.Data.ToSealed(), Aad("approval", request.Team, request.Epoch, request.Id));
                    if (Parse(plaintext, TeamJson.Default.TeamApprovalData) is { } data &&
                        (request.File is null || request.File == FileId(key, data.Secret)))
                    {
                        var fileId = FileId(key, data.Secret);
                        IReadOnlyList<string> tags;
                        try
                        {
                            tags = ReadValid(store, SecretPath(fileId), state, key)?.Data.Tags ?? [];
                        }
                        catch (TeamFileGatedException)
                        {
                            tags = [];
                        }

                        result.Add(new VerifiedRequest(request, data, Convert.ToHexStringLower(SHA256.HashData(env.Body)), tags,
                            gate.GetValueOrDefault(fileId)));
                    }
                }
                catch (CryptographicException)
                {
                    // Tampered: ignore.
                }
                finally
                {
                    if (plaintext is not null)
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encKey);
        }

        return result;
    }

    /// <summary>Distinct current admins (not the requester) whose signed, unexpired vote covers exactly this request.</summary>
    private static HashSet<string> ValidVotes(ITeamStore store, TeamState state, VerifiedRequest request, DateTimeOffset now)
    {
        var voters = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in store.List(ApprovalDir).Where(f => f.Name.StartsWith(request.Request.Id + ".", StringComparison.Ordinal))
                     .Select(f => $"{ApprovalDir}/{f.Name}"))
        {
            if (path.EndsWith(".req.json", StringComparison.Ordinal) || ReadEnvelope(store, path) is not { } env ||
                Parse(env.Body, TeamJson.Default.TeamApprovalVote) is not { } vote)
            {
                continue;
            }

            if (vote.Team == state.TeamId && vote.Id == request.Request.Id && vote.RequestHash == request.Hash && vote.Voter != request.Request.Member &&
                vote.Until > now && vote.Until - vote.Ts <= MaxGrant && path.EndsWith($".{vote.Voter}.json", StringComparison.Ordinal) &&
                state.Active.TryGetValue(vote.Voter, out var voter) && voter.Admin && Verify(voter.SignKey, env))
            {
                voters.Add(vote.Voter);
            }
        }

        return voters;
    }

    private static int Required(TeamPolicyFile policy, string name, IReadOnlyList<string> tags) =>
        policy.Rules.Where(r => SecretVault.PatternMatches(r.Pattern, name, tags)).Select(r => r.Approvals).DefaultIfEmpty(0).Max();

    /// <summary>Votes a request needs: the team policy, and at least what the Hub's gate demands (tags may be unreadable while gated).</summary>
    private static int Need(TeamPolicyFile policy, VerifiedRequest r) => Math.Max(Required(policy, r.Data.Secret, r.Tags), r.Floor);

    // ---- Hub gate: protected file ids -> votes, enforced by the Hub ----------------------------

    private const string GatePath = "gate.json";

    private static Dictionary<string, int> ReadGate(ITeamStore store) =>
        store is not FolderTeamStore && store.Read(GatePath, MaxFileBytes) is { } bytes && Parse(bytes, TeamJson.Default.TeamGateFile) is { } gate
            ? new Dictionary<string, int>(gate.Files, StringComparer.Ordinal)
            : new Dictionary<string, int>(StringComparer.Ordinal);

    private static void WriteGate(ITeamStore store, Dictionary<string, int> files) =>
        store.Write(GatePath, JsonSerializer.SerializeToUtf8Bytes(new TeamGateFile { Files = files }, TeamJson.Default.TeamGateFile));

    /// <summary>Recomputes the whole gate from the policy (admins; the Hub lets only its approvers lower it).</summary>
    private static void RefreshGate(ITeamStore store, TeamState state, byte[] key, TeamPolicyFile policy)
    {
        if (store is FolderTeamStore)
        {
            return;
        }

        var files = new Dictionary<string, int>(StringComparer.Ordinal);
        try
        {
            foreach (var (_, file, data) in ReadAll(store, state, key))
            {
                if (!data.Deleted && Required(policy, data.Name, data.Tags) is var n and > 0)
                {
                    files[file.Id] = n;
                }
            }
        }
        catch (TeamFileGatedException)
        {
            throw OnlyApprovers();
        }

        if (files.Count > 0 || store.Read(GatePath, MaxFileBytes) is not null)
        {
            WriteGate(store, files);
        }
    }

    /// <summary>Protects a newly written secret right away (any member may raise the gate; only approvers lower it).</summary>
    private static void RaiseGate(ITeamStore store, TeamPolicyFile policy, string fileId, TeamSecretData data)
    {
        if (store is FolderTeamStore || data.Deleted || Required(policy, data.Name, data.Tags) is not (var n and > 0))
        {
            return;
        }

        var gate = ReadGate(store);
        if (gate.GetValueOrDefault(fileId) < n)
        {
            gate[fileId] = n;
            WriteGate(store, gate);
        }
    }

    private static UnspokenException OnlyApprovers() => new(
        "Some team secrets are protected and this device isn't a Hub approver, so it can't re-key or re-protect them. " +
        "Ask the Hub operator: unspoken-hub team approver add <team> <principal>", ExitCode.Denied);

    /// <summary>The admin-signed policy. Once a version was seen, a missing or older file is refused (rollback).</summary>
    internal static TeamPolicyFile LoadPolicy(ITeamStore store, TeamState state, int pinned)
    {
        if (store.Read(PolicyPath, MaxFileBytes) is null)
        {
            return pinned == 0
                ? new TeamPolicyFile { Team = state.TeamId }
                : throw Corrupt("the team policy (approval rules) was deleted");
        }

        if (ReadEnvelope(store, PolicyPath) is not { } env || Parse(env.Body, TeamJson.Default.TeamPolicyFile) is not { } policy ||
            policy.Team != state.TeamId || !state.Active.TryGetValue(policy.By, out var by) || !by.Admin || !Verify(by.SignKey, env))
        {
            throw Corrupt("the team policy isn't signed by a current admin");
        }

        return policy.Version >= pinned ? policy : throw Corrupt($"the team policy was rolled back (this device already saw version {pinned})");
    }

    /// <summary>Removes requests older than a day whose votes have all expired.</summary>
    private static void CleanupApprovals(ITeamStore store)
    {
        var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromDays(1) - MaxGrant;
        foreach (var file in store.List(ApprovalDir).Where(f => f.Modified < cutoff))
        {
            store.Delete($"{ApprovalDir}/{file.Name}");
        }
    }

    private static byte[] ApprovalKey(byte[] key) => HMACSHA256.HashData(key, Bytes($"{Label}/approval-key"));

    private const string PolicyPath = "policy.json";

    private const string ApprovalDir = "approvals";

    private static string RequestFile(string id) => $"{ApprovalDir}/{id.ToUpperInvariant()}.req.json";

    private static string VotePath(string id, string voter) => $"{ApprovalDir}/{id}.{voter}.json";

    [System.Text.RegularExpressions.GeneratedRegex("^[A-Za-z2-9]{6}$")]
    private static partial System.Text.RegularExpressions.Regex ApprovalIdRegex();
}

internal sealed class TeamPolicyRule
{
    public string Pattern { get; set; } = "";
    public int Approvals { get; set; }
}

internal sealed class TeamPolicyFile
{
    public string Team { get; set; } = "";
    public int Version { get; set; }
    public string By { get; set; } = "";
    public DateTimeOffset Ts { get; set; }
    public List<TeamPolicyRule> Rules { get; set; } = [];
}

internal sealed class TeamApprovalRequest
{
    public string Team { get; set; } = "";
    public int Epoch { get; set; }
    public string Id { get; set; } = "";
    public string Member { get; set; } = "";
    public DateTimeOffset Ts { get; set; }

    /// <summary>Target secret file id, in plain text so the Hub can release exactly that file once approvers voted.</summary>
    public string? File { get; set; }

    public SealedModel Data { get; set; } = new();
}

internal sealed class TeamGateFile
{
    public Dictionary<string, int> Files { get; set; } = [];
}

internal sealed class TeamApprovalData
{
    public string Secret { get; set; } = "";
}

internal sealed class TeamApprovalVote
{
    public string Team { get; set; } = "";
    public string Id { get; set; } = "";
    public string RequestHash { get; set; } = "";
    public string Voter { get; set; } = "";
    public DateTimeOffset Ts { get; set; }
    public DateTimeOffset Until { get; set; }
}
