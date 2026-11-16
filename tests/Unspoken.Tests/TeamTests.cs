using Unspoken.Core;

namespace Unspoken.Tests;

public sealed class TeamTests : IDisposable
{
    private readonly TestHome _alice = new();
    private readonly TestHome _bob = new();
    private readonly TestHome _carol = new();
    private readonly byte[] _aliceKey;
    private readonly byte[] _bobKey;
    private readonly byte[] _carolKey;
    private readonly string _folder;

    public TeamTests()
    {
        _aliceKey = _alice.CreateVault(("local-only", "alice-local-value"));
        _bobKey = _bob.CreateVault();
        _carolKey = _carol.CreateVault();
        _folder = Path.Combine(_alice.Root, "shared");
    }

    public void Dispose()
    {
        _alice.Dispose();
        _bob.Dispose();
        _carol.Dispose();
    }

    private T With<T>(TestHome home, byte[] key, Func<SecretVault, T> action)
    {
        using var vault = SecretVault.Open(home.Paths, key, writable: true);
        var result = action(vault);
        vault.Save();
        return result;
    }

    private void With(TestHome home, byte[] key, Action<SecretVault> action) => With(home, key, v =>
    {
        action(v);
        return 0;
    });

    private void CreateTeamWithBob()
    {
        With(_alice, _aliceKey, v => TeamVault.CreateTeam(v, "acme", _folder, "alice"));
        var join = With(_bob, _bobKey, v => TeamVault.Join(v, _folder, memberName: "bob"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "bob", join.Code));
        Assert.True(With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")).Joined);
    }

    private string Read(TestHome home, byte[] key, string name)
    {
        using var vault = SecretVault.Open(home.Paths, key, writable: false);
        return SecretResolver.CreateSource(vault, vault.Sources["acme"]).GetSecret(name, null);
    }

    [Fact]
    public void A_confirmed_member_reads_secrets_through_a_link_like_any_source()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "db-password", "team-db-value-123"));

        With(_bob, _bobKey, v => v.Link("db", "acme", "db-password", null));
        using var vault = SecretVault.Open(_bob.Paths, _bobKey, writable: false);
        Assert.Equal("team-db-value-123", SecretResolver.Resolve(vault, "db"));

        var secrets = TeamVault.Secrets(vault, "acme");
        Assert.Equal("db-password", Assert.Single(secrets).Name);
        Assert.Equal("alice", secrets[0].Writer);
    }

    [Fact]
    public void Nothing_in_the_folder_reveals_names_or_values()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "stripe-live-key", "sk_live_planted_value"));

        foreach (var file in Directory.GetFiles(_folder, "*", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("sk_live_planted_value", text, StringComparison.Ordinal);
            Assert.DoesNotContain("stripe-live-key", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_pending_member_has_no_access_and_a_wrong_code_is_refused()
    {
        With(_alice, _aliceKey, v => TeamVault.CreateTeam(v, "acme", _folder, "alice"));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "x", "secret-x-value"));
        var join = With(_bob, _bobKey, v => TeamVault.Join(v, _folder, memberName: "bob"));
        Assert.Matches("^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$", join.Code);

        Assert.Equal(ExitCode.Denied, Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "x")).Code);
        var ex = Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "bob", "AAAA-AAAA-AAAA")));
        Assert.Equal(ExitCode.Denied, ex.Code);
        Assert.True(With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")).StillPending);

        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "bob", join.Code.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal)));
        With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"));
        Assert.Equal("secret-x-value", Read(_bob, _bobKey, "x"));
    }

    [Fact]
    public void A_swapped_join_request_does_not_match_the_code()
    {
        With(_alice, _aliceKey, v => TeamVault.CreateTeam(v, "acme", _folder, "alice"));
        var bob = With(_bob, _bobKey, v => TeamVault.Join(v, _folder, memberName: "bob"));
        var bobRequest = Path.Combine(_folder, "requests", bob.MemberId + ".json");
        File.Delete(bobRequest);

        // An attacker with folder access files a request under bob's name with their own keys.
        With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "bob"));

        Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "bob", bob.Code)));
    }

    [Fact]
    public void Only_admins_can_admit_members()
    {
        CreateTeamWithBob();
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "carol"));

        var ex = Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code)));
        Assert.Equal(ExitCode.Denied, ex.Code);
    }

    [Fact]
    public void A_removed_member_cannot_read_new_entries_and_old_ones_stay_readable_for_others()
    {
        CreateTeamWithBob();
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "carol"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code));
        With(_carol, _carolKey, v => TeamVault.Sync(v, "acme"));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "old-secret", "old-secret-value", generated: true));
        Assert.Equal("old-secret-value", Read(_carol, _carolKey, "old-secret"));

        var removed = With(_alice, _aliceKey, v => TeamVault.Remove(v, "acme", "carol", rotateGenerated: true));
        With(_bob, _bobKey, v => TeamVault.Put(v, "acme", "new-secret", "new-secret-value"));

        Assert.Equal(2, removed.Epoch);
        Assert.Equal(["old-secret"], removed.Exposed);
        Assert.Equal(["old-secret"], removed.Rotated);
        Assert.NotEqual("old-secret-value", Read(_bob, _bobKey, "old-secret"));
        Assert.Equal("new-secret-value", Read(_alice, _aliceKey, "new-secret"));
        Assert.Equal(ExitCode.Denied, Assert.ThrowsAny<UnspokenException>(() => Read(_carol, _carolKey, "new-secret")).Code);

        // Even with her old team key and the raw files, nothing of epoch 2 was wrapped for carol.
        Assert.Empty(Directory.GetFiles(Path.Combine(_folder, "keys"), "e000002-" + carol.MemberId + ".json"));
    }

    [Fact]
    public void Entries_from_non_members_or_moved_files_are_ignored()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "a", "value-of-a"));
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "b", "value-of-b"));
        var files = Directory.GetFiles(Path.Combine(_folder, "secrets"));

        // Swap the two files: signatures are still valid, but each name no longer matches its file.
        var tmp = files[0] + ".swap";
        File.Move(files[0], tmp);
        File.Move(files[1], files[0]);
        File.Move(tmp, files[1]);

        Assert.ThrowsAny<UnspokenException>(() => Read(_bob, _bobKey, "a"));
        Assert.Equal(2, With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")).Ignored);
    }

    [Fact]
    public void A_tampered_or_rolled_back_log_is_detected()
    {
        CreateTeamWithBob();
        var second = Path.Combine(_folder, "log", "000002.json");
        var original = File.ReadAllBytes(second);

        File.Delete(second);
        Assert.Contains("rolled back", Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"))).Message,
            StringComparison.Ordinal);

        var tampered = (byte[])original.Clone();
        tampered[tampered.Length / 2] ^= 0x01;
        File.WriteAllBytes(second, tampered);
        Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")));

        File.WriteAllBytes(second, original);
        Assert.False(With(_bob, _bobKey, v => TeamVault.Sync(v, "acme")).StillPending);
    }

    [Fact]
    public void A_non_admin_cannot_forge_membership_changes()
    {
        CreateTeamWithBob();
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "carol"));

        // Bob isn't an admin: nothing gets appended to the log.
        Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code)));
        Assert.False(File.Exists(Path.Combine(_folder, "log", "000003.json")));
    }

    [Fact]
    public void History_shows_who_changed_what()
    {
        CreateTeamWithBob();
        using var vault = SecretVault.Open(_bob.Paths, _bobKey, writable: false);
        var history = TeamVault.History(vault, "acme");

        Assert.Equal(["create", "add"], history.Select(h => h.Action));
        Assert.All(history, h => Assert.Equal("alice", h.By));
        Assert.Equal("bob", history[1].Member);
    }

    [Fact]
    public void Own_entries_written_under_an_old_key_are_moved_on_sync()
    {
        CreateTeamWithBob();
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "carol"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code));
        With(_bob, _bobKey, v => TeamVault.Put(v, "acme", "late", "late-value-1"));
        var stale = Directory.GetFiles(Path.Combine(_folder, "secrets")).Single();
        var staleCopy = File.ReadAllBytes(stale);

        // Bob's write arrives only after alice's removal re-sealed everything (sync lag).
        File.Delete(stale);
        With(_alice, _aliceKey, v => TeamVault.Remove(v, "acme", "carol"));
        File.WriteAllBytes(stale, staleCopy);

        var result = With(_bob, _bobKey, v => TeamVault.Sync(v, "acme"));
        Assert.Equal(1, result.Resealed);
        Assert.Equal("late-value-1", Read(_alice, _aliceKey, "late"));
    }

    [Fact]
    public void Deleting_leaves_a_signed_record_of_who_did_it()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "x", "secret-x-value"));
        Assert.True(With(_bob, _bobKey, v => TeamVault.Delete(v, "acme", "x")));

        using (var vault = SecretVault.Open(_alice.Paths, _aliceKey, writable: false))
        {
            var info = Assert.Single(TeamVault.Secrets(vault, "acme"));
            Assert.True(info.Deleted);
            Assert.Equal("bob", info.Writer);
            Assert.False(TeamVault.Exists(vault, "acme", "x"));
            Assert.Empty(SecretResolver.CreateSource(vault, vault.Sources["acme"]).ListSecretNames());
        }

        Assert.Equal(ExitCode.NotFound, Assert.ThrowsAny<UnspokenException>(() => Read(_alice, _aliceKey, "x")).Code);
        Assert.False(With(_bob, _bobKey, v => TeamVault.Delete(v, "acme", "x")));

        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "x", "secret-x-again"));
        Assert.Equal("secret-x-again", Read(_bob, _bobKey, "x"));
    }

    [Fact]
    public void Repair_accepts_the_folders_log_after_a_conflict_and_reports_lost_changes()
    {
        CreateTeamWithBob();
        var carol = With(_carol, _carolKey, v => TeamVault.Join(v, _folder, memberName: "carol"));
        With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "carol", carol.Code, admin: true));
        With(_carol, _carolKey, v => TeamVault.Sync(v, "acme"));

        // Alice adds dave; at the same time carol (other admin) removes bob. The sync tool keeps carol's 000004 and
        // renames alice's copy.
        var dave = new TestHome();
        try
        {
            var daveKey = dave.CreateVault();
            var daveJoin = With(dave, daveKey, v => TeamVault.Join(v, _folder, memberName: "dave"));
            With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "dave", daveJoin.Code));
            var log = Path.Combine(_folder, "log");
            File.Move(Path.Combine(log, "000004.json"), Path.Combine(log, "000004 (alice-laptop).json"));
            With(_carol, _carolKey, v => TeamVault.Remove(v, "acme", "bob"));

            Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.Sync(v, "acme")));

            var repaired = With(_alice, _aliceKey, v => TeamVault.Repair(v, "acme"));
            Assert.True(repaired.Diverged);
            Assert.Equal(["#4 add dave"], repaired.LostChanges);
            Assert.Equal(["000004 (alice-laptop).json"], repaired.MovedFiles);
            Assert.Empty(With(_alice, _aliceKey, v => TeamVault.Sync(v, "acme")).Conflicts);

            // Dave's request was consumed by the lost invite; his next sync files it again with the same code.
            File.Delete(Path.Combine(_folder, "requests", daveJoin.MemberId + ".json"));
            Assert.True(With(dave, daveKey, v => TeamVault.Sync(v, "acme")).StillPending);
            With(_alice, _aliceKey, v => TeamVault.Invite(v, "acme", "dave", daveJoin.Code));
            Assert.True(With(dave, daveKey, v => TeamVault.Sync(v, "acme")).Joined);
        }
        finally
        {
            dave.Dispose();
        }
    }

    [Fact]
    public void Approval_rules_are_refused_for_shared_folder_teams()
    {
        CreateTeamWithBob();

        var ex = Assert.ThrowsAny<UnspokenException>(() => With(_alice, _aliceKey, v => TeamVault.SetRule(v, "acme", "prod-*", 1)));
        Assert.Contains("Unspoken Hub feature", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(_folder, "policy.json")));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.SetRule(v, "acme", "*", 1))).Code);
    }

    [Fact]
    public void Leaving_refuses_while_secrets_are_still_linked()
    {
        CreateTeamWithBob();
        With(_alice, _aliceKey, v => TeamVault.Put(v, "acme", "x", "secret-x-value"));
        With(_bob, _bobKey, v => v.Link("x", "acme", "x", null));

        Assert.ThrowsAny<UnspokenException>(() => With(_bob, _bobKey, v => TeamVault.Leave(v, "acme")));
        With(_bob, _bobKey, v => v.Remove("x"));
        With(_bob, _bobKey, v => TeamVault.Leave(v, "acme"));

        using var vault = SecretVault.Open(_bob.Paths, _bobKey, writable: false);
        Assert.Empty(vault.Teams);
        Assert.Empty(vault.Sources);
    }
}
