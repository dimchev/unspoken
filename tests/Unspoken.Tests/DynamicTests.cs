using System.Net;
using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Tests;

internal sealed class FakeMinter : ISecretMinter
{
    public List<string> Minted { get; } = [];
    public List<string> Revoked { get; } = [];
    public bool FailMint { get; set; }
    public bool FailRevoke { get; set; }

    public MintedSecret Mint(TimeSpan ttl)
    {
        if (FailMint)
        {
            throw new UnspokenException("mint failed");
        }

        var user = $"unspoken_user{Minted.Count:D5}";
        Minted.Add(user);
        return new MintedSecret($"minted-password-{Minted.Count}", new Dictionary<string, string> { ["PGUSER"] = user, ["PGHOST"] = "db.local" },
            DateTimeOffset.UtcNow + ttl, user, new Dictionary<string, string> { ["SESSION_TOKEN"] = $"session-token-{Minted.Count}" });
    }

    public void Revoke(string handle)
    {
        if (FailRevoke)
        {
            throw new UnspokenException("revoke failed");
        }

        Revoked.Add(handle);
    }
}

internal sealed class FakeStdinCli(Func<string, IReadOnlyList<string>, ToolRunner.Result>? respond = null)
{
    public List<(string Tool, List<string> Args, Dictionary<string, string> Env, string Stdin)> Calls { get; } = [];

    public ToolRunner.Result Run(string tool, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env, string stdin)
    {
        Calls.Add((tool, args.ToList(), env.ToDictionary(), stdin));
        return respond?.Invoke(tool, args) ?? new ToolRunner.Result(0, "", "");
    }
}

public class DynamicSecretBrokerTests
{
    private static (SecretBroker Broker, FakeMinter Minter) Setup(TestHome home, bool sensitive = false)
    {
        var broker = BrokerFactory.Unlocked(home, ("pg-admin", "admin-password-1", [], true), ("plain", "plain-value-1", [], false));
        BrokerFactory.WithVault(broker, v => v.SetDynamic("pg", new DynamicConfig
        {
            Kind = DynamicConfig.Postgres, CredentialRef = "pg-admin", Settings = { ["host"] = "db.local", ["database"] = "app" },
        }, sensitive: sensitive));
        var minter = new FakeMinter();
        broker.MinterFactory = (_, _, _) => minter;
        return (broker, minter);
    }

    [Fact]
    public void A_run_gets_a_fresh_credential_with_companions_and_it_is_revoked_afterwards()
    {
        using var home = new TestHome();
        var (broker, minter) = Setup(home);

        var run = broker.PrepareRun("copilot", [new("PGPASSWORD", "pg"), new("PGHOST", "plain")], [], "psql");

        Assert.Equal("minted-password-1", run.Environment["PGPASSWORD"]);
        Assert.Equal("unspoken_user00000", run.Environment["PGUSER"]);
        Assert.Equal("plain-value-1", run.Environment["PGHOST"]); // explicit binding wins over the companion
        Assert.Equal("session-token-1", run.Environment["SESSION_TOKEN"]);
        Assert.Contains(run.Redactions, r => r.Value == "minted-password-1");
        Assert.Contains(run.Redactions, r => r.Value == "session-token-1");
        Assert.DoesNotContain(run.Redactions, r => r.Value == "unspoken_user00000");
        Assert.Single(broker.ActiveLeases());

        broker.Release(run);

        Assert.Equal(["unspoken_user00000"], minter.Revoked);
        Assert.Empty(broker.ActiveLeases());
    }

    [Fact]
    public void Each_use_mints_a_new_credential()
    {
        using var home = new TestHome();
        var (broker, _) = Setup(home);

        var first = broker.PrepareSecrets("copilot", ["pg"], "run", "x", "x");
        var second = broker.PrepareSecrets("copilot", ["pg"], "run", "x", "x");

        Assert.NotEqual(first.Environment["pg"], second.Environment["pg"]);
    }

    [Fact]
    public void A_failed_revoke_keeps_the_lease_and_the_sweep_retries_it()
    {
        using var home = new TestHome();
        var (broker, minter) = Setup(home);
        minter.FailRevoke = true;
        var run = broker.PrepareSecrets("copilot", ["pg"], "run", "x", "x");

        broker.Release(run);
        Assert.Single(broker.ActiveLeases());

        minter.FailRevoke = false;
        Assert.Equal(0, broker.SweepExpiredLeases()); // not expired yet
        Assert.Equal(1, broker.SweepExpiredLeases(all: true));
        Assert.Empty(broker.ActiveLeases());
    }

    [Fact]
    public void Expired_leases_are_swept_on_the_next_use()
    {
        using var home = new TestHome();
        var (broker, minter) = Setup(home);
        minter.FailRevoke = true;
        broker.Release(broker.PrepareSecrets("copilot", ["pg"], "run", "x", "x"));
        BrokerFactory.WithVault(broker, v => v.Leases[0].Expires = DateTimeOffset.UtcNow.AddMinutes(-1));

        minter.FailRevoke = false;
        broker.PrepareSecrets("copilot", ["plain"], "run", "x", "x");

        Assert.Equal(["unspoken_user00000"], minter.Revoked);
        Assert.Empty(broker.ActiveLeases());
    }

    [Fact]
    public void Nothing_is_minted_before_approval()
    {
        using var home = new TestHome();
        var (broker, minter) = Setup(home, sensitive: true);

        Assert.Throws<ApprovalRequiredException>(() => broker.PrepareSecrets("copilot", ["pg"], "run", "x", "x"));
        Assert.Empty(minter.Minted);
    }

    [Fact]
    public void A_later_failure_revokes_what_was_already_minted()
    {
        using var home = new TestHome();
        var (broker, minter) = Setup(home);
        BrokerFactory.WithVault(broker, v => v.SetDynamic("pg2", new DynamicConfig
        {
            Kind = DynamicConfig.Postgres, CredentialRef = "pg-admin", Settings = { ["host"] = "second" },
        }));
        var second = new FakeMinter { FailMint = true };
        broker.MinterFactory = (c, _, _) => c.OptionalSetting("host") == "second" ? second : minter;

        Assert.ThrowsAny<UnspokenException>(() => broker.PrepareSecrets("copilot", ["pg", "pg2"], "run", "x", "x"));

        Assert.Equal(minter.Minted, minter.Revoked);
        Assert.Empty(broker.ActiveLeases());
    }

    [Fact]
    public void Dynamic_secrets_have_no_stored_value_and_their_credential_must_be_local()
    {
        using var home = new TestHome();
        var (broker, _) = Setup(home);
        using var vault = broker.OpenVault(writable: true);

        Assert.ThrowsAny<UnspokenException>(() => vault.GetValueForInjection("pg"));
        Assert.DoesNotContain(vault.AllValuesForRedaction(), r => r.Key == "pg");
        Assert.Equal("dynamic:postgres", vault.Find("pg")!.LinkedTo);
        Assert.ThrowsAny<UnspokenException>(() => vault.SetDynamic("x", new DynamicConfig { Kind = DynamicConfig.Postgres, CredentialRef = "missing" }));
        Assert.ThrowsAny<UnspokenException>(() => vault.SetDynamic("x", new DynamicConfig { Kind = DynamicConfig.Postgres, CredentialRef = "pg" }));
    }
}

public class DynamicMinterTests
{
    private static readonly ManualTime Time = new(new DateTimeOffset(2026, 11, 11, 10, 0, 0, TimeSpan.Zero));

    private static DynamicConfig Postgres() => new()
    {
        Kind = DynamicConfig.Postgres, CredentialRef = "admin",
        Settings = { ["host"] = "db.local", ["port"] = "5433", ["database"] = "app", ["admin-user"] = "postgres", ["sslmode"] = "require" },
        Grants = ["app_readonly"],
    };

    [Fact]
    public void Postgres_creates_an_expiring_role_with_secrets_only_in_env_and_stdin()
    {
        var cli = new FakeStdinCli();
        var minted = new PostgresMinter(Postgres(), _ => "admin-password-1", cli.Run, Time).Mint(TimeSpan.FromMinutes(15));

        var call = Assert.Single(cli.Calls);
        Assert.Equal("psql", call.Tool);
        Assert.DoesNotContain(call.Args, a => a.Contains(minted.Value, StringComparison.Ordinal) || a.Contains("admin-password-1", StringComparison.Ordinal));
        Assert.Equal("admin-password-1", call.Env["PGPASSWORD"]);
        Assert.Equal("postgres", call.Env["PGUSER"]);
        Assert.Contains($"CREATE ROLE \"{minted.Handle}\" LOGIN PASSWORD '{minted.Value}' VALID UNTIL '2026-11-11 10:15:00+00'", call.Stdin,
            StringComparison.Ordinal);
        Assert.Contains("IN ROLE \"app_readonly\"", call.Stdin, StringComparison.Ordinal);
        Assert.Matches("^unspoken_[a-z0-9]{10}$", minted.Handle!);
        Assert.Equal(minted.Handle, minted.Env["PGUSER"]);
        Assert.Equal(("db.local", "5433", "app", "require"), (minted.Env["PGHOST"], minted.Env["PGPORT"], minted.Env["PGDATABASE"], minted.Env["PGSSLMODE"]));
        Assert.Equal(Time.Now.AddMinutes(15), minted.Expires);
    }

    [Fact]
    public void Postgres_revoke_drops_only_roles_unspoken_created()
    {
        var cli = new FakeStdinCli();
        var minter = new PostgresMinter(Postgres(), _ => "admin-password-1", cli.Run, Time);

        minter.Revoke("unspoken_abcde12345");
        Assert.Contains("DROP ROLE \"unspoken_abcde12345\"", cli.Calls[0].Stdin, StringComparison.Ordinal);
        Assert.Contains("pg_terminate_backend", cli.Calls[0].Stdin, StringComparison.Ordinal);

        Assert.Equal(ExitCode.Denied, Assert.ThrowsAny<UnspokenException>(() => minter.Revoke("postgres")).Code);
        Assert.Single(cli.Calls);
    }

    [Fact]
    public void Psql_errors_never_echo_the_passwords()
    {
        string? password = null;
        var cli = new FakeStdinCli((_, _) => new ToolRunner.Result(1, "", "ERROR: role exists\nLINE 1: CREATE ROLE x LOGIN PASSWORD '" + password + "' admin-password-1"));
        var minter = new PostgresMinter(Postgres(), _ => "admin-password-1", (t, a, e, s) =>
        {
            password = System.Text.RegularExpressions.Regex.Match(s, "PASSWORD '([^']+)'").Groups[1].Value;
            return cli.Run(t, a, e, s);
        }, Time);

        var ex = Assert.ThrowsAny<UnspokenException>(() => minter.Mint(TimeSpan.FromMinutes(5)));
        Assert.DoesNotContain(password!, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("admin-password-1", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("app\"; DROP TABLE x; --")]
    [InlineData("a b")]
    public void Invalid_role_names_are_refused(string role) =>
        Assert.ThrowsAny<UnspokenException>(() => PostgresMinter.ValidateRole(role));

    private static DynamicConfig SqlServer(bool contained) => new()
    {
        Kind = DynamicConfig.SqlServer, CredentialRef = "admin",
        Settings = { ["server"] = "tcp:sql.local,1433", ["database"] = "app", ["admin-user"] = "sa" },
        Grants = ["db_datareader"],
    };

    [Fact]
    public void SqlServer_creates_a_login_in_master_and_a_user_in_the_database()
    {
        var cli = new FakeStdinCli();
        var config = SqlServer(contained: false);
        config.Settings["trust-server-certificate"] = "true";
        var minted = new SqlServerMinter(config, _ => "admin-password-1", cli.Run, Time).Mint(TimeSpan.FromMinutes(15));

        Assert.Equal(2, cli.Calls.Count);
        Assert.Equal(["-S", "tcp:sql.local,1433", "-d", "master", "-U", "sa", "-b", "-I", "-C"], cli.Calls[0].Args);
        Assert.Contains($"CREATE LOGIN [{minted.Handle}] WITH PASSWORD = N'{minted.Value}'", cli.Calls[0].Stdin, StringComparison.Ordinal);
        Assert.Contains($"ALTER ROLE [db_datareader] ADD MEMBER [{minted.Handle}]", cli.Calls[1].Stdin, StringComparison.Ordinal);
        Assert.Equal("admin-password-1", cli.Calls[0].Env["SQLCMDPASSWORD"]);
        Assert.Equal(minted.Handle, minted.Env["SQLCMDUSER"]);
        Assert.Matches("[A-Z]", minted.Value);
        Assert.Matches("[0-9]", minted.Value);
    }

    [Fact]
    public void SqlServer_contained_mode_creates_only_a_database_user_and_revokes_it()
    {
        var cli = new FakeStdinCli();
        var config = SqlServer(contained: true);
        config.Settings["contained"] = "true";
        var minter = new SqlServerMinter(config, _ => "admin-password-1", cli.Run, Time);

        var minted = minter.Mint(TimeSpan.FromMinutes(15));
        minter.Revoke(minted.Handle!);

        Assert.Equal(2, cli.Calls.Count);
        Assert.All(cli.Calls, c => Assert.Equal("app", c.Args[3]));
        Assert.Contains($"CREATE USER [{minted.Handle}] WITH PASSWORD", cli.Calls[0].Stdin, StringComparison.Ordinal);
        Assert.Contains($"DROP USER [{minted.Handle}]", cli.Calls[1].Stdin, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_drops_the_login_when_creating_the_user_fails()
    {
        var calls = 0;
        var cli = new FakeStdinCli((_, _) => ++calls == 2 ? new ToolRunner.Result(1, "Msg 15151 cannot find role", "") : new ToolRunner.Result(0, "", ""));

        Assert.ThrowsAny<UnspokenException>(() => new SqlServerMinter(SqlServer(false), _ => "admin-password-1", cli.Run, Time).Mint(TimeSpan.FromMinutes(5)));
        Assert.Contains(cli.Calls, c => c.Stdin.Contains("DROP LOGIN", StringComparison.Ordinal));
    }

    [Fact]
    public void Aws_sts_assumes_the_role_with_a_signed_request()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """
            <AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>
              <AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret-1</SecretAccessKey>
              <SessionToken>temp-session-1</SessionToken><Expiration>2026-11-11T10:15:00Z</Expiration>
            </Credentials></AssumeRoleResult></AssumeRoleResponse>
            """));
        var config = new DynamicConfig
        {
            Kind = DynamicConfig.AwsSts, CredentialRef = "aws-sk",
            Settings = { ["role-arn"] = "arn:aws:iam::123456789012:role/deploy", ["region"] = "eu-west-1", ["auth"] = "access-key", ["access-key-id"] = "AKIABASE" },
        };

        var minted = new AwsStsMinter(config, _ => "base-secret-1", new HttpClient(http), Time).Mint(TimeSpan.FromMinutes(5));

        Assert.Equal("temp-secret-1", minted.Value);
        Assert.Equal("ASIATEMP", minted.Env["AWS_ACCESS_KEY_ID"]);
        Assert.Equal("temp-session-1", minted.SecretEnv!["AWS_SESSION_TOKEN"]);
        Assert.Null(minted.Handle);
        var request = http.Requests[0];
        Assert.Equal("https://sts.eu-west-1.amazonaws.com/", request.Url);
        Assert.Contains("Credential=AKIABASE/20261111/eu-west-1/sts/aws4_request", request.Headers["Authorization"], StringComparison.Ordinal);
        Assert.Contains("DurationSeconds=900", request.Body, StringComparison.Ordinal); // STS minimum
        Assert.Contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fdeploy", request.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void Aws_sts_access_denied_maps_to_denied()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.Forbidden, "<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>"));
        var config = new DynamicConfig
        {
            Kind = DynamicConfig.AwsSts, CredentialRef = "aws-sk",
            Settings = { ["role-arn"] = "arn:aws:iam::123456789012:role/deploy", ["auth"] = "access-key", ["access-key-id"] = "AKIABASE" },
        };

        var ex = Assert.ThrowsAny<UnspokenException>(() => new AwsStsMinter(config, _ => "base-secret-1", new HttpClient(http), Time).Mint(TimeSpan.FromMinutes(15)));
        Assert.Equal(ExitCode.Denied, ex.Code);
    }

    [Theory]
    [InlineData("arn:aws:iam::123:role/x")]
    [InlineData("arn:aws:s3:::bucket")]
    public void Invalid_role_arns_are_refused(string arn) => Assert.ThrowsAny<UnspokenException>(() => AwsStsMinter.ValidateRoleArn(arn));

    [Fact]
    public void Azure_token_uses_the_resource_as_scope()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"access_token":"eyJ.arm","expires_in":3600}"""));
        var config = new DynamicConfig
        {
            Kind = DynamicConfig.AzureToken, CredentialRef = "sp-secret",
            Settings = { ["resource"] = "https://management.azure.com", ["auth"] = "service-principal", ["tenant"] = "t1", ["client-id"] = "c1" },
        };

        var minted = new AzureTokenMinter(config, _ => "client-secret-1", new HttpClient(http)).Mint(TimeSpan.FromMinutes(15));

        Assert.Equal("eyJ.arm", minted.Value);
        Assert.True(minted.Expires > DateTimeOffset.UtcNow.AddMinutes(50));
        Assert.Contains("scope=https%3A%2F%2Fmanagement.azure.com%2F.default", http.Requests[0].Body, StringComparison.Ordinal);
        Assert.Equal("https://management.azure.com", AzureTokenMinter.NormalizeResource("https://management.azure.com/"));
    }

    [Fact]
    public void HashiCorp_dynamic_reads_a_lease_maps_env_and_revokes_it()
    {
        var http = new FakeHttp(r => r.Method == HttpMethod.Get
            ? (HttpStatusCode.OK, """{"lease_id":"database/creds/ro/abc","lease_duration":3600,"data":{"username":"v-ro-1","password":"hv-pw-1"}}""")
            : (HttpStatusCode.NoContent, ""));
        var source = new SourceConfig { Kind = SourceConfig.HashiCorpVault, VaultUrl = "https://vault.local", Auth = "token", ClientSecretRef = "hv-token" };
        var config = new DynamicConfig
        {
            Kind = DynamicConfig.HashiCorp, Settings = { ["source"] = "hv", ["path"] = "database/creds/ro" }, Env = { ["PGUSER"] = "username" },
        };
        var minter = new HashiCorpDynamicMinter(config, _ => "hvs.token", name => name == "hv" ? source : null, new HttpClient(http), Time);

        var minted = minter.Mint(TimeSpan.FromMinutes(15));
        minter.Revoke(minted.Handle!);

        Assert.Equal(("hv-pw-1", "v-ro-1", "database/creds/ro/abc"), (minted.Value, minted.Env["PGUSER"], minted.Handle));
        Assert.Equal(Time.Now.AddMinutes(15), minted.Expires);
        Assert.Equal("https://vault.local/v1/database/creds/ro", http.Requests[0].Url);
        Assert.Equal((HttpMethod.Put, "https://vault.local/v1/sys/leases/revoke"), (http.Requests[1].Method, http.Requests[1].Url));
        Assert.Contains("\"lease_id\":\"database/creds/ro/abc\"", http.Requests[1].Body, StringComparison.Ordinal);
    }
}

public class DynamicAddParsingTests
{
    private static DynamicConfig Parse(string args) => Unspoken.Cli.DynamicCommands.ParseAdd(args.Split(' ')).Config;

    [Fact]
    public void Postgres_and_sqlserver()
    {
        var pg = Parse("pg --postgres db.local:5433/app --admin-user postgres --admin-password-from pg-admin --grant app_ro,app_rw --ttl 10m");
        Assert.Equal(("db.local", "5433", "app", "pg-admin", 10), (pg.Settings["host"], pg.Settings["port"], pg.Settings["database"], pg.CredentialRef, pg.TtlMinutes));
        Assert.Equal(["app_ro", "app_rw"], pg.Grants);

        var sql = Parse("s --sqlserver tcp:x.database.windows.net,1433/app --admin-user a --admin-password-from p --contained");
        Assert.Equal(("tcp:x.database.windows.net,1433", "app", "true"), (sql.Settings["server"], sql.Settings["database"], sql.Settings["contained"]));
    }

    [Fact]
    public void Azure_aws_and_hashicorp()
    {
        Assert.Equal("managed-identity", Parse("t --azure-token https://storage.azure.com/").Settings["auth"]);
        Assert.Equal("service-principal", Parse("t --azure-token https://management.azure.com --tenant t --client-id c --client-secret-from s").Settings["auth"]);

        var aws = Parse("a --aws-assume-role arn:aws:iam::123456789012:role/deploy --access-key-id AKIA1 --secret-key-from sk --ttl 5m");
        Assert.Equal(("access-key", "sk", 15), (aws.Settings["auth"], aws.CredentialRef, aws.TtlMinutes));

        var hv = Parse("h --hashicorp-creds hv/database/creds/ro --env PGUSER=username");
        Assert.Equal(("hv", "database/creds/ro", "username"), (hv.Settings["source"], hv.Settings["path"], hv.Env["PGUSER"]));
    }

    [Theory]
    [InlineData("x --postgres db/app --admin-user a")]
    [InlineData("x --postgres dbonly --admin-user a --admin-password-from p")]
    [InlineData("x --postgres db/app --admin-user a --admin-password-from p --grant bad;role")]
    [InlineData("x --azure-token https://m --auth bogus")]
    [InlineData("x --aws-assume-role not-an-arn")]
    [InlineData("x --hashicorp-creds hv")]
    [InlineData("x --postgres db/app --sqlserver s/db")]
    public void Invalid_definitions_are_refused(string args) => Assert.ThrowsAny<UnspokenException>(() => Parse(args));
}
