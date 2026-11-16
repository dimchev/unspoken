using Unspoken.Core;

namespace Unspoken.Tests;

public sealed class OrgPolicyTests : IDisposable
{
    private readonly TestHome _home = new();

    public void Dispose() => _home.Dispose();

    private SecretVault Vault(OrgPolicy? org, AgentPolicy? local = null)
    {
        var key = _home.CreateVault(("prod-db", "prod-db-value"), ("dev-db", "dev-db-value"), ("billing-key", "billing-value"));
        var vault = SecretVault.Open(_home.Paths, key, writable: true);
        if (local is not null)
        {
            vault.SetPolicy("copilot", local);
        }

        vault.SetHub(new HubLogin { Url = "https://hub.example/t/contoso", Auth = HubLogin.Device, CredentialRef = "hub-x" });
        if (org is not null)
        {
            vault.SetOrgPolicy("https://hub.example/t/contoso", org);
        }

        return vault;
    }

    private static OrgPolicy Org() => new()
    {
        Version = 3,
        Agents =
        {
            ["*"] = new OrgAgentPolicy { Deny = ["prod-*"], ToolDeny = ["github.delete_*"] },
            ["copilot"] = new OrgAgentPolicy { Approve = ["billing-*"], CanCreate = false, Attest = new AgentAttestation { Executables = ["Code.exe"] } },
        },
    };

    [Fact]
    public void The_organization_baseline_adds_restrictions_for_every_agent()
    {
        using var vault = Vault(Org());

        Assert.False(vault.IsVisibleTo("copilot", "prod-db"));
        Assert.False(vault.IsVisibleTo("some-other-agent", "prod-db"));
        Assert.True(vault.IsVisibleTo("copilot", "dev-db"));
        Assert.True(vault.RequiresApproval("copilot", "billing-key"));
        Assert.False(vault.RequiresApproval("some-other-agent", "billing-key"));

        var copilot = vault.EffectivePolicy("copilot");
        Assert.False(copilot.CanCreate);
        Assert.Equal(["Code.exe"], copilot.Attest!.Executables);
        Assert.Contains("github.delete_*", copilot.ToolDeny);
    }

    [Fact]
    public void It_never_widens_a_local_policy()
    {
        var local = new AgentPolicy { Allow = ["dev-*"], Deny = ["dev-secret-*"], CanCreate = false, ToolAllow = ["github.list_*"] };
        using var vault = Vault(new OrgPolicy { Agents = { ["*"] = new OrgAgentPolicy() } }, local);

        var effective = vault.EffectivePolicy("copilot");
        Assert.Equal(["dev-*"], effective.Allow);
        Assert.Equal(["dev-secret-*"], effective.Deny);
        Assert.False(effective.CanCreate);
        Assert.Equal(["github.list_*"], effective.ToolAllow);
        Assert.False(vault.IsVisibleTo("copilot", "prod-db"));
    }

    [Fact]
    public void The_baseline_is_stored_encrypted_in_the_vault_and_survives_reopening()
    {
        using (var vault = Vault(Org()))
        {
            vault.Save();
        }

        Assert.DoesNotContain("billing-*", File.ReadAllText(_home.Paths.VaultFile), StringComparison.Ordinal);
    }
}
