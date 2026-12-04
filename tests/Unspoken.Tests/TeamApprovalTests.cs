using System.Collections.Concurrent;
using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Tests;

/// <summary>Stands in for a Hub: "https://hub.test/..." team locations backed by a local folder (the real Hub is tested privately).</summary>
internal sealed class FakeHubStore(string location, string folder) : ITeamStore
{
    private static readonly ConcurrentDictionary<string, string> Folders = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Folders whose secret files this fake Hub withholds, as a Hub does until team approval.</summary>
    public static readonly ConcurrentDictionary<string, bool> Withheld = new(StringComparer.OrdinalIgnoreCase);
    private readonly FolderTeamStore _inner = new(folder);

    public static string Register(string folder)
    {
        TeamStores.Remote = (loc, vault) => Folders.TryGetValue(loc, out var f) ? new FakeHubStore(loc, f) : HubClient.Open(loc, vault);
        var location = $"https://hub.test/{Guid.NewGuid():N}/acme";
        Folders[location] = folder;
        return location;
    }

    public string Location { get; } = location;
    public IReadOnlyList<TeamStoreEntry> List(string dir) => _inner.List(dir);
    public byte[]? Read(string path, int maxBytes) =>
        Withheld.ContainsKey(folder) && path.StartsWith("secrets/", StringComparison.Ordinal) && _inner.Read(path, maxBytes) is not null
            ? throw new TeamFileGatedException(path)
            : _inner.Read(path, maxBytes);
    public void Write(string path, byte[] data) => _inner.Write(path, data);
    public bool TryCreate(string path, byte[] data) => _inner.TryCreate(path, data);
    public void Delete(string path) => _inner.Delete(path);
}

public sealed class TeamApprovalTests : IDisposable
{
    private readonly TestHome _alice = new();
    private readonly TestHome _bob = new();
    private readonly TestHome _carol = new();
    private readonly byte[] _aliceKey;
    private readonly byte[] _bobKey;
    private readonly byte[] _carolKey;
    private readonly string _folder;
    private readonly string _url;

    public TeamApprovalTests()
    {
        _aliceKey = _alice.CreateVault();
        _bobKey = _bob.CreateVault();
        _carolKey = _carol.CreateVault();
        _folder = Path.Combine(_alice.Root, "hub-team");
        _url = FakeHubStore.Register(_folder);
    }

    public void Dispose()
    {
        _alice.Dispose();
        _bob.Dispose();
        _carol.Dispose();
    }

    private static T With<T>(TestHome home, byte[] key, Func<SecretVault, T> action)
    {
        using var vault = SecretVault.Open(home.Paths, key, writable: true);
        var result = action(vault);
        vault.Save();
        return result;
    }

    private static void With(TestHome home, byte[] key, Action<SecretVault> action) => With(home, key, v =>
    {
        action(v);
        return 0;
    });

    private static string Read(TestHome home, byte[] key, string name)
    {
        using var vault = SecretVault.Open(home.Paths, key, writable: false);
        return SecretResolver.CreateSource(vault, vault.Sources["acme"]).GetSecret(name, null);
    }

    private void CreateTeamWithBob()
    {
        With(_alice, _aliceKey, v => TeamVault.CreateTeam(v, "acme", _url, "alice"));
        var join = With(_bob, _bobKey, v => TeamVault.Join(v, _url, memberName: "bob"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "bob", join.Code));
        With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"));
    }

    private void AddCarolAsAdmin()
    {
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _url, memberName: "carol"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code, admin: true));
        With(_carol, _carolKey, v => TeamVault.Sync(v, "acme"));
    }

    private static string RequestId(UnspokenException ex) =>
        System.Text.RegularExpressions.Regex.Match(ex.Message, "approve <team> ([A-Z2-9]{6})").Groups[1].Value;

    private SecretBroker BobsBroker()
    {
        var session = new SessionStore(_bob.Paths);
        session.Save(_bobKey, DateTimeOffset.UtcNow.AddHours(1));
        ConfigStore.Save(_bob.Paths, new UnspokenConfig { ApprovalWaitSeconds = 20 });
        return new SecretBroker(_bob.Paths, session, new AuditLog(_bob.Paths));
    }

    [Fact]
    public async Task An_agent_call_waits_for_team_admins_and_continues_when_approved()
    {
        CreateTeamWithBob();
        AddCarolAsAdmin();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-db-value"));
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));
        With(_bob, _bobKey, v => v.Link("prod", "acme", "prod-db", null));
        var broker = BobsBroker();

        var admin = Task.Run(async () =>
        {
            while (true)
            {
                await Task.Delay(100);
                using var vault = SecretVault.Open(_alice.Paths, _aliceKey, writable: false);
                if (TeamVault.Approvals(vault, "acme").FirstOrDefault() is { } request)
                {
                    TeamVault.Approve(vault, "acme", request.Id, TimeSpan.FromMinutes(5));
                    return;
                }
            }
        });

        var prepared = await Unspoken.Cli.ApprovalFlow.WithApprovalAsync(broker, "copilot",
            () => broker.PrepareSecrets("copilot", ["prod"], "run", "psql", "cmd=psql"), pollInterval: TimeSpan.FromMilliseconds(100));

        await admin;
        Assert.Equal("prod-db-value", prepared.Environment["prod"]);
    }

    [Fact]
    public async Task A_withdrawn_team_request_stops_the_waiting_agent()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-db-value"));
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));
        With(_bob, _bobKey, v => v.Link("prod", "acme", "prod-db", null));
        var broker = BobsBroker();

        var admin = Task.Run(async () =>
        {
            while (true)
            {
                await Task.Delay(100);
                using var vault = SecretVault.Open(_alice.Paths, _aliceKey, writable: false);
                if (TeamVault.Approvals(vault, "acme").FirstOrDefault() is { } request)
                {
                    TeamVault.DenyRequest(vault, "acme", request.Id);
                    return;
                }
            }
        });

        var ex = await Assert.ThrowsAnyAsync<UnspokenException>(() => Unspoken.Cli.ApprovalFlow.WithApprovalAsync(broker, "copilot",
            () => broker.PrepareSecrets("copilot", ["prod"], "run", "psql", "cmd=psql"), pollInterval: TimeSpan.FromMilliseconds(100)));

        await admin;
        Assert.Equal(ExitCode.Denied, ex.Code);
    }

    [Fact]
    public void Team_approval_rules_need_enough_distinct_admins()
    {
        CreateTeamWithBob();
        AddCarolAsAdmin();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-db-value", tags: ["prod"]));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "dev-db", "dev-db-value"));
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "tag:prod", 2));

        Assert.Equal("dev-db-value", Read(_bob, _bobKey, "dev-db"));
        var first = Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-db"));
        Assert.Equal(ExitCode.ApprovalRequired, first.Code);
        var id = RequestId(first);

        // Retrying doesn't pile up requests.
        Assert.Equal(id, RequestId(Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-db"))));

        var afterOne = With(_alice, _aliceKey, v => TeamVault.Approve(v, "acme", id, TimeSpan.FromMinutes(15)));
        Assert.False(afterOne.Approved);
        Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-db"));

        Assert.True(With(_carol, _carolKey, v => TeamVault.Approve(v, "acme", id, TimeSpan.FromMinutes(15))).Approved);
        Assert.Equal("prod-db-value", Read(_bob, _bobKey, "prod-db"));
    }

    [Fact]
    public void Nobody_approves_their_own_request_and_members_cant_vote_or_set_rules()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-db-value"));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.SetRule(v, "acme", "*", 0))).Code);
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));

        var aliceId = RequestId(Assert.ThrowsAny<UnspokenException>(() => Read(_alice, _aliceKey, "prod-db")));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.Approve(v, "acme", aliceId, TimeSpan.FromMinutes(5)))).Code);

        var bobId = RequestId(Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-db")));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Approve(v, "acme", bobId, TimeSpan.FromMinutes(5)))).Code);
    }

    [Fact]
    public void A_vote_for_a_different_request_does_not_count()
    {
        CreateTeamWithBob();
        AddCarolAsAdmin();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-a", "prod-a-value"));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-b", "prod-b-value"));
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));

        var idA = RequestId(Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-a")));
        var idB = RequestId(Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-b")));
        With(_alice, _aliceKey, v => TeamVault.Approve(v, "acme", idA, TimeSpan.FromMinutes(15)));

        // A Hub operator copying alice's vote onto request B (renamed file) must not approve B.
        var dir = Path.Combine(_folder, "approvals");
        var vote = Directory.GetFiles(dir, idA + ".*.json").Single(f => !f.EndsWith(".req.json", StringComparison.Ordinal));
        File.Copy(vote, Path.Combine(dir, Path.GetFileName(vote).Replace(idA, idB, StringComparison.Ordinal)));

        Assert.Equal("prod-a-value", Read(_bob, _bobKey, "prod-a"));
        Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "prod-b"));
    }

    [Fact]
    public void A_rolled_back_or_deleted_policy_is_refused()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));
        var policy = Path.Combine(_folder, "policy.json");
        var v1 = File.ReadAllBytes(policy);
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "*", 1));
        With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"));

        File.WriteAllBytes(policy, v1);
        Assert.Contains("rolled back", Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"))).Message,
            StringComparison.Ordinal);

        File.Delete(policy);
        Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")));
    }

    [Fact]
    public void Rules_and_new_secrets_keep_the_hub_gate_up_to_date_without_revealing_names()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-db-value"));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "dev-db", "dev-db-value"));
        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1));

        int Protected() => System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_folder, "gate.json")))
            .RootElement.GetProperty("files").EnumerateObject().Count();

        Assert.Equal(1, Protected());
        With(_bob, _bobKey, v => TeamVault.Put(v, "acme", "prod-api", "prod-api-value"));
        Assert.Equal(2, Protected());
        Assert.DoesNotContain("prod", File.ReadAllText(Path.Combine(_folder, "gate.json")), StringComparison.Ordinal);

        With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 0));
        Assert.Equal(0, Protected());
    }

    [Fact]
    public void A_secret_the_hub_withholds_can_still_be_linked_but_a_missing_one_cant()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "prod-db", "prod-value-1234"));
        FakeHubStore.Withheld[_folder] = true;
        try
        {
            using var vault = SecretVault.Open(_bob.Paths, _bobKey, writable: false);
            Assert.True(TeamVault.Exists(vault, "acme", "prod-db"));
            Assert.False(TeamVault.Exists(vault, "acme", "no-such-secret"));
        }
        finally
        {
            FakeHubStore.Withheld.TryRemove(_folder, out _);
        }
    }

    [Fact]
    public void Requiring_more_approvals_than_admins_is_refused()
    {
        CreateTeamWithBob();
        Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "*", 2)));
        using var vault = SecretVault.Open(_alice.Paths, _aliceKey, writable: false);
        Assert.False(TeamVault.IsLoosening(vault, "acme", "*", 1));
    }
}
