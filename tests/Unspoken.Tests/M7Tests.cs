using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

public class CommandBoundApprovalTests
{
    private static SecretBroker Setup(TestHome home, string scope = ApprovalScope.Command)
    {
        var broker = BrokerFactory.Unlocked(home, ("prod-db", "prod-password-1", ["prod"], true));
        BrokerFactory.WithVault(broker, v => v.ApprovalScope = scope);
        return broker;
    }

    private static PreparedRun Run(SecretBroker broker, string[] argv, string cwd) =>
        broker.PrepareRun("copilot", [new("PGPASSWORD", "prod-db")], [], Path.GetFileName(argv[0]), argv, cwd);

    private static void Approve(SecretBroker broker, string id, bool anyCommand = false) =>
        BrokerFactory.WithVault(broker, v => v.Approve(id, TimeSpan.FromMinutes(15), anyCommand));

    [Fact]
    public void An_approval_covers_only_the_exact_command_and_folder()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        string[] select = ["psql", "-c", "select 1"];

        var first = Assert.Throws<ApprovalRequiredException>(() => Run(broker, select, home.Root));
        Approve(broker, first.RequestId);

        Assert.Equal("prod-password-1", Run(broker, select, home.Root).Environment["PGPASSWORD"]);
        Assert.Throws<ApprovalRequiredException>(() => Run(broker, ["psql", "-c", "drop table orders"], home.Root));
        Assert.Throws<ApprovalRequiredException>(() => Run(broker, select, Path.Combine(home.Root, "other")));
        Assert.Throws<ApprovalRequiredException>(() => Run(broker, ["./evil/psql", "-c", "select 1"], home.Root));
    }

    [Fact]
    public void The_request_shows_the_full_command_line()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var ex = Assert.Throws<ApprovalRequiredException>(() => Run(broker, ["psql", "-c", "select 1"], home.Root));

        using var vault = broker.OpenVault(writable: false);
        Assert.Equal($"psql -c \"select 1\"   (in {Path.GetFullPath(home.Root)})", vault.FindRequest(ex.RequestId)!.Command);
        Assert.NotNull(vault.FindRequest(ex.RequestId)!.Scope);
    }

    [Fact]
    public void Approving_any_command_covers_every_use()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var ex = Assert.Throws<ApprovalRequiredException>(() => Run(broker, ["psql", "-c", "select 1"], home.Root));
        Approve(broker, ex.RequestId, anyCommand: true);

        Run(broker, ["psql", "-c", "select 2"], home.Root);
        broker.PrepareSecrets("copilot", ["prod-db"], "run", "x", "x");
    }

    [Fact]
    public void Secret_scope_setting_restores_per_secret_approvals()
    {
        using var home = new TestHome();
        var broker = Setup(home, ApprovalScope.Secret);

        var ex = Assert.Throws<ApprovalRequiredException>(() => Run(broker, ["psql", "-c", "select 1"], home.Root));
        Assert.Null(ex.Scope);
        Approve(broker, ex.RequestId);

        Run(broker, ["psql", "-c", "anything else"], home.Root);
    }

    [Fact]
    public void Http_approvals_are_bound_to_method_and_url()
    {
        using var home = new TestHome();
        var broker = Setup(home);
        BrokerFactory.WithVault(broker, v => v.AllowHost("prod-db", "api.example.com"));
        BrokeredRequest Get(string url) => new() { Method = "GET", Url = url, Auth = new HttpAuth("bearer", "prod-db") };

        var ex = Assert.Throws<ApprovalRequiredException>(() => broker.PrepareHttp("copilot", Get("https://api.example.com/v1/orders")));
        Approve(broker, ex.RequestId);

        broker.PrepareHttp("copilot", Get("https://api.example.com/v1/orders")).Request.Dispose();
        Assert.Throws<ApprovalRequiredException>(() => broker.PrepareHttp("copilot", Get("https://api.example.com/v1/admin")));
    }

    [Fact]
    public void Scopes_differ_by_every_part()
    {
        var a = ApprovalScope.ForRun("psql", ["-c", "x"], "C:\\a");
        Assert.NotEqual(a, ApprovalScope.ForRun("psql", ["-c x"], "C:\\a"));
        Assert.NotEqual(a, ApprovalScope.ForRun("psql", ["-c", "x"], "C:\\b"));
        Assert.NotEqual(ApprovalScope.ForHttp("GET", "https://x/a"), ApprovalScope.ForHttp("POST", "https://x/a"));
    }
}

internal sealed class FakeAttestor(bool verified) : IAgentAttestor
{
    public int Calls { get; private set; }

    public AttestationResult Check(AgentAttestation rule)
    {
        Calls++;
        return new AttestationResult(verified, verified ? "runs under Code.exe" : "no Code.exe among the calling processes");
    }
}

public class AttestationTests
{
    private static SecretBroker Setup(TestHome home, IAgentAttestor? attestor)
    {
        var broker = BrokerFactory.Unlocked(home, ("api-key", "api-key-value-1", [], false));
        BrokerFactory.WithVault(broker, v => v.SetPolicy("copilot", new AgentPolicy
        {
            Attest = new AgentAttestation { Executables = ["Code.exe"], Publisher = "Microsoft Corporation" },
        }));
        broker.Attestor = attestor;
        return broker;
    }

    [Fact]
    public void A_spoofed_agent_name_is_refused_and_flagged()
    {
        using var home = new TestHome();
        var broker = Setup(home, new FakeAttestor(verified: false));

        var ex = Assert.ThrowsAny<UnspokenException>(() => broker.PrepareSecrets("copilot", ["api-key"], "run", "x", "x"));

        Assert.Equal(ExitCode.Denied, ex.Code);
        Assert.Contains("could not be verified", ex.Message, StringComparison.Ordinal);
        var flagged = Assert.Single(broker.Audit.ReadAll(), e => e.Action == "attest");
        Assert.False(flagged.Ok);
        Assert.Equal("copilot", flagged.Agent);
    }

    [Fact]
    public void A_verified_agent_works_and_is_checked_once()
    {
        using var home = new TestHome();
        var attestor = new FakeAttestor(verified: true);
        var broker = Setup(home, attestor);

        broker.PrepareSecrets("copilot", ["api-key"], "run", "x", "x");
        broker.PrepareSecrets("copilot", ["api-key"], "run", "x", "x");

        Assert.Equal(1, attestor.Calls);
    }

    [Fact]
    public void Agents_without_a_rule_and_builds_without_an_attestor()
    {
        using var home = new TestHome();
        var broker = Setup(home, attestor: null);

        broker.PrepareSecrets("claude-code", ["api-key"], "run", "x", "x");
        Assert.Equal(ExitCode.Denied, Assert.ThrowsAny<UnspokenException>(() => broker.PrepareSecrets("copilot", ["api-key"], "run", "x", "x")).Code);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Microsoft VS Code\Code.exe", true)]
    [InlineData(@"C:\Users\x\Downloads\code.exe", true)] // file names compare case-insensitively on Windows only
    [InlineData("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", true)]
    [InlineData(@"C:\tools\Code.exe.bak", false)]
    public void Executables_match_by_name_or_path_fragment(string path, bool expected)
    {
        var rule = new AgentAttestation { Executables = ["Code.exe", "/Visual Studio Code.app/"] };
        Assert.Equal(expected && (OperatingSystem.IsWindows() || !path.Contains("code.exe", StringComparison.Ordinal)),
            ProcessAttestor.Matches(rule, path.Replace('\\', Path.DirectorySeparatorChar)));
    }

    [Fact]
    public void The_real_process_tree_is_checked_against_signatures()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var ancestors = ProcessAttestor.Ancestors();
        Assert.NotEmpty(ancestors);
        Assert.Contains(ancestors, p => Path.GetFileName(p).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase));

        var attestor = new ProcessAttestor();
        Assert.True(attestor.Check(new AgentAttestation { Executables = ["dotnet.exe"], Publisher = "Microsoft Corporation" }).Verified);
        Assert.False(attestor.Check(new AgentAttestation { Executables = ["dotnet.exe"], Publisher = "Evil Corp" }).Verified);
        Assert.False(attestor.Check(new AgentAttestation { Executables = ["definitely-not-running.exe"] }).Verified);
    }
}

public class EncryptedAuditTests
{
    [Fact]
    public void Entries_are_encrypted_once_the_vault_has_an_audit_key_and_readable_when_unlocked()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        var audit = new AuditLog(home.Paths);
        audit.Record("set", ok: true, secret: "before-key", detail: "plain");

        using (var vault = SecretVault.Open(home.Paths, dek, writable: true))
        {
            Assert.Equal(AuditKeyStatus.Created, audit.SyncKey(vault));
            vault.Save();
        }

        audit.Record("run", ok: true, secret: "prod-db", detail: "cmd=psql", agent: "copilot");

        var raw = File.ReadAllText(home.Paths.AuditFile);
        Assert.DoesNotContain("prod-db", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("copilot", raw, StringComparison.Ordinal);
        Assert.Contains("before-key", raw, StringComparison.Ordinal); // older entries stay as they were
        Assert.Null(audit.Verify()); // the chain verifies while locked

        using var reader = SecretVault.Open(home.Paths, dek, writable: false);
        var entries = AuditLog.Decrypt(audit.ReadAll(), reader);
        Assert.Equal(("prod-db", "cmd=psql", "copilot"), (entries[1].Secret, entries[1].Detail, entries[1].Agent));
        Assert.Equal("before-key", entries[0].Secret);
    }

    [Fact]
    public void A_replaced_public_key_is_detected_and_restored()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        var audit = new AuditLog(home.Paths);
        using (var vault = SecretVault.Open(home.Paths, dek, writable: true))
        {
            audit.SyncKey(vault);
            vault.Save();
        }

        // An agent swaps in its own key so it could read new entries.
        using var attacker = System.Security.Cryptography.ECDiffieHellman.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        File.WriteAllText(home.Paths.AuditKeyFile, Convert.ToBase64String(attacker.ExportSubjectPublicKeyInfo()));
        audit.Record("run", ok: true, secret: "s1", agent: "a1");

        using var vault2 = SecretVault.Open(home.Paths, dek, writable: false);
        Assert.Equal("[encrypted to a different key]", AuditLog.Decrypt(audit.ReadAll(), vault2)[0].Detail);
        Assert.Equal(AuditKeyStatus.Replaced, audit.SyncKey(vault2));

        audit.Record("run", ok: true, secret: "s2", agent: "a2");
        Assert.Equal("s2", AuditLog.Decrypt(audit.ReadAll(), vault2)[1].Secret);
    }

    [Fact]
    public void A_deleted_public_key_is_restored_and_moving_encrypted_payloads_breaks_the_chain()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        var audit = new AuditLog(home.Paths);
        using var vault = SecretVault.Open(home.Paths, dek, writable: true);
        audit.SyncKey(vault);
        vault.Save();
        audit.Record("run", ok: true, secret: "s1");
        audit.Record("run", ok: true, secret: "s2");

        File.Delete(home.Paths.AuditKeyFile);
        Assert.Equal(AuditKeyStatus.Restored, audit.SyncKey(vault));

        var lines = File.ReadAllLines(home.Paths.AuditFile);
        var first = System.Text.Json.Nodes.JsonNode.Parse(lines[0])!;
        first["enc"] = System.Text.Json.Nodes.JsonNode.Parse(lines[1])!["enc"]!.GetValue<string>();
        File.WriteAllLines(home.Paths.AuditFile, [first.ToJsonString(), lines[1]]);
        Assert.Equal(1, audit.Verify());
    }
}
