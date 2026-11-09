using Unspoken.Core;

namespace Unspoken.Tests;

internal static class BrokerFactory
{
    /// <summary>A vault with an unlocked session, as after 'unspoken unlock'.</summary>
    public static SecretBroker Unlocked(TestHome home, params (string Name, string Value, string[] Tags, bool Sensitive)[] secrets)
    {
        var dek = SecretVault.Create(home.Paths, TestHome.Password, TestHome.FastIterations);
        using (var vault = SecretVault.Open(home.Paths, dek, writable: true))
        {
            foreach (var (name, value, tags, sensitive) in secrets)
            {
                vault.Set(name, value, tags, sensitive: sensitive);
            }

            vault.Save();
        }

        var session = new SessionStore(home.Paths);
        session.Save(dek, DateTimeOffset.UtcNow.AddHours(1));
        return new SecretBroker(home.Paths, session, new AuditLog(home.Paths));
    }

    public static void WithVault(SecretBroker broker, Action<SecretVault> change)
    {
        using var vault = broker.OpenVault(writable: true);
        change(vault);
        vault.Save();
    }
}

public class PolicyTests
{
    private static SecretBroker Setup(TestHome home) => BrokerFactory.Unlocked(home,
        ("dev-db", "dev-password-1", ["dev"], false),
        ("prod-db", "prod-password-1", ["prod"], false),
        ("OPENAI_API_KEY", "sk-test-123456", ["ai"], false),
        ("signing-key", "signing-key-value", ["prod"], true));

    [Fact]
    public void Without_policies_everything_except_sensitive_is_allowed()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var run = broker.PrepareRun("copilot", [new("DB", "dev-db"), new("P", "prod-db")], [], "psql");

        Assert.Equal("dev-password-1", run.Environment["DB"]);
        Assert.Equal("prod-password-1", run.Environment["P"]);
    }

    [Fact]
    public void Deny_rules_win_and_are_audited()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy { Deny = ["tag:prod"] }));

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("copilot", [new("P", "prod-db")], [], "psql"));

        Assert.Equal(ExitCode.Denied, ex.Code);
        Assert.Contains(broker.Audit.ReadAll(), e => e.Action == "run" && !e.Ok && e.Agent == "copilot");
    }

    [Fact]
    public void Allow_list_limits_an_agent_and_other_agents_use_default()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetPolicy("cursor", new AgentPolicy { Allow = ["OPENAI_*", "tag:dev"] });
            v.SetPolicy(AgentName.Default, new AgentPolicy { Allow = ["tag:dev"] });
        });

        Assert.NotNull(broker.PrepareRun("cursor", [new("K", "OPENAI_API_KEY")], [], "python"));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("cursor", [new("P", "prod-db")], [], "x")).Code);
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("unknown-agent", [new("K", "OPENAI_API_KEY")], [], "x")).Code);
    }

    [Fact]
    public void Sensitive_secret_needs_approval_then_works_until_the_grant_expires()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("claude-code", [new("K", "signing-key")], [], "node"));
        Assert.Equal(ExitCode.ApprovalRequired, ex.Code);
        var id = ex.Message.Split("unspoken approve ")[1][..5];

        // Retrying before approval reuses the same request instead of piling up new ones.
        var again = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("claude-code", [new("K", "signing-key")], [], "node"));
        Assert.Contains($"approve {id}", again.Message, StringComparison.Ordinal);

        BrokerFactory.WithVault(broker, v => v.Approve(id, TimeSpan.FromMinutes(5)));
        Assert.Equal("signing-key-value", broker.PrepareRun("claude-code", [new("K", "signing-key")], [], "node").Environment["K"]);

        // The grant is per agent.
        Assert.Equal(ExitCode.ApprovalRequired,
            Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("cursor", [new("K", "signing-key")], [], "node")).Code);
    }

    [Fact]
    public void Approve_patterns_in_a_policy_also_require_approval()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy { Approve = ["tag:prod"] }));

        Assert.Equal(ExitCode.ApprovalRequired,
            Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("copilot", [new("P", "prod-db")], [], "psql")).Code);
        Assert.NotNull(broker.PrepareRun("copilot", [new("D", "dev-db")], [], "psql"));
    }

    [Fact]
    public void Tag_injection_skips_secrets_the_agent_may_not_see()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy { Deny = ["prod-db"] }));

        // 'prod' tag = prod-db (denied, skipped) + signing-key (sensitive -> approval)
        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("copilot", [], ["prod"], "deploy"));
        Assert.Equal(ExitCode.ApprovalRequired, ex.Code);
        Assert.DoesNotContain("prod-db", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Redactions_cover_every_vault_secret_not_just_injected_ones()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var run = broker.PrepareRun("x", [new("D", "dev-db")], [], "x");

        Assert.Contains(run.Redactions, r => r.Value == "prod-password-1");
    }

    [Fact]
    public void Agents_can_generate_but_never_overwrite_and_policy_can_forbid_creating()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var info = broker.Generate("copilot", "new-token", 24, "hex", ["ci"], "CI token", sensitive: false);
        Assert.True(info.Generated);

        Assert.Equal(ExitCode.Usage,
            Assert.ThrowsAny<UnspokenException>(() => broker.Generate("copilot", "dev-db", 24, "alnum", [], null, false)).Code);

        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy { CanCreate = false }));
        Assert.Equal(ExitCode.Denied,
            Assert.ThrowsAny<UnspokenException>(() => broker.Generate("copilot", "another", 24, "alnum", [], null, false)).Code);
    }

    [Fact]
    public void Policies_live_inside_the_encrypted_vault()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v => v.SetPolicy("very-unique-agent-name", new AgentPolicy { Deny = ["*"] }));

        Assert.DoesNotContain("very-unique-agent-name", File.ReadAllText(home.Paths.VaultFile), StringComparison.Ordinal);
    }

    [Fact]
    public void Locked_vault_is_reported_with_guidance()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        broker.Session.Clear();

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("x", [new("D", "dev-db")], [], "x"));
        Assert.Equal(ExitCode.Locked, ex.Code);
        Assert.Contains("unspoken unlock", ex.Message, StringComparison.Ordinal);
    }
}
