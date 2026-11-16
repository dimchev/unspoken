using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Tests;

internal sealed class FakeCli(Func<string, IReadOnlyList<string>, IReadOnlyDictionary<string, string>, ToolRunner.Result> respond)
{
    public List<(string Tool, List<string> Args, Dictionary<string, string> Env)> Calls { get; } = [];

    public ToolRunner.Result Run(string tool, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env)
    {
        Calls.Add((tool, args.ToList(), env.ToDictionary()));
        return respond(tool, args, env);
    }
}

public class HashiCorpVaultTests
{
    private static HashiCorpVaultSource Source(FakeHttp http, int? kv = null, string? ns = null) =>
        new("https://vault.example.com:8200/", "kv", kv, ns, new StaticTokenProvider(() => "hvs.test"), new HttpClient(http));

    [Fact]
    public void Reads_a_field_from_kv2_with_token_and_namespace_headers()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"data":{"data":{"username":"app","password":"hv-secret-1"}}}"""));

        Assert.Equal("hv-secret-1", Source(http, ns: "team-a").GetSecret("app/db#password", "3"));
        Assert.Equal("https://vault.example.com:8200/v1/kv/data/app/db?version=3", http.Requests[0].Url);
        Assert.Equal("hvs.test", http.Requests[0].Headers["X-Vault-Token"]);
        Assert.Equal("team-a", http.Requests[0].Headers["X-Vault-Namespace"]);
    }

    [Fact]
    public void Single_field_or_value_field_needs_no_name_but_several_fields_do()
    {
        Assert.Equal("only-1", Source(new FakeHttp(_ => (HttpStatusCode.OK, """{"data":{"data":{"token":"only-1"}}}"""))).GetSecret("x", null));
        Assert.Equal("v-123", Source(new FakeHttp(_ => (HttpStatusCode.OK, """{"data":{"data":{"a":"1","value":"v-123"}}}"""))).GetSecret("x", null));

        var ex = Assert.ThrowsAny<UnspokenException>(() =>
            Source(new FakeHttp(_ => (HttpStatusCode.OK, """{"data":{"data":{"user":"u-1","pass":"p-1"}}}"""))).GetSecret("x", null));
        Assert.Contains("user, pass", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("p-1", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Kv1_uses_the_plain_path()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"data":{"value":"kv1-value"}}"""));
        Assert.Equal("kv1-value", Source(http, kv: 1).GetSecret("app/key", null));
        Assert.Equal("https://vault.example.com:8200/v1/kv/app/key", http.Requests[0].Url);
    }

    [Fact]
    public void Lists_recursively()
    {
        var http = new FakeHttp(r => r.RequestUri!.AbsolutePath switch
        {
            "/v1/kv/metadata/" => (HttpStatusCode.OK, """{"data":{"keys":["top","app/"]}}"""),
            "/v1/kv/metadata/app/" => (HttpStatusCode.OK, """{"data":{"keys":["db","api"]}}"""),
            _ => (HttpStatusCode.NotFound, "{}"),
        });

        Assert.Equal(["top", "app/db", "app/api"], Source(http).ListSecretNames());
    }

    [Theory]
    [InlineData("http://vault.example.com")]
    [InlineData("https://user:pw@vault.example.com")]
    [InlineData("ftp://vault.example.com")]
    public void Unsafe_addresses_are_rejected(string address) =>
        Assert.ThrowsAny<UnspokenException>(() => SourceSupport.NormalizeAddress(address, "x"));

    [Fact]
    public void Plain_http_is_allowed_for_localhost_dev_servers() =>
        Assert.Equal("http://127.0.0.1:8200", SourceSupport.NormalizeAddress("http://127.0.0.1:8200/", "x"));

    [Theory]
    [InlineData("../sys/raw")]
    [InlineData("a/../../b")]
    [InlineData("a b")]
    public void Path_traversal_is_rejected(string path) =>
        Assert.ThrowsAny<UnspokenException>(() => Source(new FakeHttp(_ => (HttpStatusCode.OK, "{}"))).GetSecret(path, null));

    [Fact]
    public void AppRole_logs_in_once_and_uses_the_client_token()
    {
        var http = new FakeHttp(r => r.RequestUri!.AbsolutePath == "/v1/auth/approle/login"
            ? (HttpStatusCode.OK, """{"auth":{"client_token":"hvs.approle","lease_duration":3600}}""")
            : (HttpStatusCode.OK, """{"data":{"data":{"value":"via-approle"}}}"""));
        var tokens = new AppRoleTokenProvider("https://vault.example.com", null, "role-1", () => "secret-id-1", new HttpClient(http));
        var source = new HashiCorpVaultSource("https://vault.example.com", null, null, null, tokens, new HttpClient(http));

        Assert.Equal("via-approle", source.GetSecret("x", null));
        Assert.Equal("via-approle", source.GetSecret("x", null));

        Assert.Equal(3, http.Requests.Count);
        Assert.Contains("\"secret_id\":\"secret-id-1\"", http.Requests[0].Body, StringComparison.Ordinal);
        Assert.Equal("hvs.approle", http.Requests[1].Headers["X-Vault-Token"]);
    }

    [Fact]
    public void Denied_maps_to_a_policy_hint()
    {
        var ex = Assert.ThrowsAny<UnspokenException>(() => Source(new FakeHttp(_ => (HttpStatusCode.Forbidden, "{}"))).GetSecret("x", null));
        Assert.Equal(ExitCode.Denied, ex.Code);
    }
}

public class AwsSecretsManagerTests
{
    private static readonly AwsCredentials Creds = new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    private static readonly ManualTime Time = new(new DateTimeOffset(2015, 8, 30, 12, 36, 0, TimeSpan.Zero));

    [Fact]
    public void SigV4_matches_the_aws_test_suite_get_vanilla()
    {
        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["host"] = "example.amazonaws.com",
            ["x-amz-date"] = "20150830T123600Z",
        };

        var auth = AwsSigV4.Authorization("GET", "/", "", headers, [], "us-east-1", "service", Time.Now, Creds);

        Assert.Equal("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, " +
                     "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", auth);
    }

    [Fact]
    public void Gets_a_json_field_with_a_signed_request()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"SecretString":"{\"username\":\"app\",\"password\":\"aws-pw-1\"}"}"""));
        var source = new AwsSecretsManagerSource("eu-west-1", () => Creds with { SessionToken = "session-1" }, new HttpClient(http), Time);

        Assert.Equal("aws-pw-1", source.GetSecret("prod/db#password", "AWSPREVIOUS"));

        var request = http.Requests[0];
        Assert.Equal("https://secretsmanager.eu-west-1.amazonaws.com/", request.Url);
        Assert.Equal("secretsmanager.GetSecretValue", request.Headers["x-amz-target"]);
        Assert.Equal("session-1", request.Headers["x-amz-security-token"]);
        Assert.Contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target", request.Headers["Authorization"],
            StringComparison.Ordinal);
        Assert.Equal("""{"SecretId":"prod/db","VersionStage":"AWSPREVIOUS"}""", request.Body);
    }

    [Theory]
    [InlineData("ResourceNotFoundException", ExitCode.NotFound)]
    [InlineData("com.amazonaws#AccessDeniedException", ExitCode.Denied)]
    [InlineData("UnrecognizedClientException", ExitCode.Denied)]
    public void Errors_map_by_type(string type, ExitCode code)
    {
        var http = new FakeHttp(_ => (HttpStatusCode.BadRequest, $$"""{"__type":"{{type}}","message":"do-not-echo"}"""));
        var ex = Assert.ThrowsAny<UnspokenException>(() => new AwsSecretsManagerSource("us-east-1", () => Creds, new HttpClient(http)).GetSecret("x", null));

        Assert.Equal(code, ex.Code);
        Assert.DoesNotContain("do-not-echo", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Lists_with_paging()
    {
        var http = new FakeHttp(r => r.Content!.ReadAsStringAsync().Result.Contains("NextToken", StringComparison.Ordinal)
            ? (HttpStatusCode.OK, """{"SecretList":[{"Name":"b"}]}""")
            : (HttpStatusCode.OK, """{"SecretList":[{"Name":"a"}],"NextToken":"t2"}"""));

        Assert.Equal(["a", "b"], new AwsSecretsManagerSource("us-east-1", () => Creds, new HttpClient(http)).ListSecretNames());
    }

    [Theory]
    [InlineData("us-east-1")]
    [InlineData("cn-north-1")]
    [InlineData("us-gov-west-1")]
    public void Valid_regions(string region) => Assert.Equal(region, AwsSecretsManagerSource.ValidateRegion(region));

    [Theory]
    [InlineData("evil.example/")]
    [InlineData("us-east-1.evil.example")]
    [InlineData("")]
    public void Regions_cannot_redirect_the_host(string region) =>
        Assert.ThrowsAny<UnspokenException>(() => AwsSecretsManagerSource.ValidateRegion(region));

    [Fact]
    public void China_regions_use_the_china_endpoint() =>
        Assert.Equal("secretsmanager.cn-north-1.amazonaws.com.cn", new AwsSecretsManagerSource("cn-north-1", () => Creds).Host);

    [Fact]
    public void Aws_cli_credentials_come_from_export_credentials()
    {
        var cli = new FakeCli((_, _, _) => new ToolRunner.Result(0,
            """{"Version":1,"AccessKeyId":"ASIA1","SecretAccessKey":"sk-1","SessionToken":"st-1","Expiration":"2099-01-01T00:00:00Z"}""", ""));
        var creds = AwsSecretsManagerSource.CreateCredentials(new SourceConfig { Auth = "aws-cli", Profile = "dev" }, _ => "", cli.Run);

        Assert.Equal("ASIA1", creds().AccessKeyId);
        Assert.Equal("st-1", creds().SessionToken);
        Assert.Single(cli.Calls);
        Assert.Equal(["configure", "export-credentials", "--format", "process", "--profile", "dev"], cli.Calls[0].Args);
    }
}

public class GcpSecretManagerTests
{
    [Fact]
    public void Accesses_the_latest_version_and_decodes_the_payload()
    {
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"key":"gcp-value-1"}"""));
        var http = new FakeHttp(_ => (HttpStatusCode.OK, $$$"""{"payload":{"data":"{{{payload}}}"}}"""));
        var source = new GcpSecretManagerSource("my-project-1", new StaticToken(), new HttpClient(http));

        Assert.Equal("gcp-value-1", source.GetSecret("api#key", null));
        Assert.Equal("https://secretmanager.googleapis.com/v1/projects/my-project-1/secrets/api/versions/latest:access", http.Requests[0].Url);
        Assert.Equal("Bearer test-token", http.Requests[0].Auth);
    }

    [Fact]
    public void Lists_with_paging()
    {
        var http = new FakeHttp(r => r.RequestUri!.Query.Contains("pageToken", StringComparison.Ordinal)
            ? (HttpStatusCode.OK, """{"secrets":[{"name":"projects/p/secrets/b"}]}""")
            : (HttpStatusCode.OK, """{"secrets":[{"name":"projects/p/secrets/a"}],"nextPageToken":"n2"}"""));

        Assert.Equal(["a", "b"], new GcpSecretManagerSource("my-project-1", new StaticToken(), new HttpClient(http)).ListSecretNames());
    }

    [Theory]
    [InlineData("x")]
    [InlineData("../evil")]
    [InlineData("my-project/../x")]
    public void Invalid_projects_are_rejected(string project) =>
        Assert.ThrowsAny<UnspokenException>(() => GcpSecretManagerSource.ValidateProject(project));

    [Fact]
    public void Service_account_signs_a_verifiable_jwt_for_googles_token_endpoint()
    {
        using var rsa = RSA.Create(2048);
        var key = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["client_email"] = "sa@p.iam.gserviceaccount.com",
            ["private_key"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["token_uri"] = GoogleServiceAccountTokenProvider.TokenUri,
        });
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"access_token":"ya29.x","expires_in":3600}"""));

        Assert.Equal("ya29.x", new GoogleServiceAccountTokenProvider(() => key, new HttpClient(http)).GetToken());
        Assert.Equal(GoogleServiceAccountTokenProvider.TokenUri, http.Requests[0].Url);

        var assertion = Uri.UnescapeDataString(http.Requests[0].Body!.Split("assertion=")[1]);
        var parts = assertion.Split('.');
        var signature = FromBase64Url(parts[2]);
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Contains("\"iss\":\"sa@p.iam.gserviceaccount.com\"", Encoding.UTF8.GetString(FromBase64Url(parts[1])), StringComparison.Ordinal);
    }

    [Fact]
    public void A_tampered_token_uri_is_refused()
    {
        using var rsa = RSA.Create(2048);
        var key = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["client_email"] = "sa@p", ["private_key"] = rsa.ExportPkcs8PrivateKeyPem(), ["token_uri"] = "https://evil.example/token",
        });
        var http = new FakeHttp(_ => (HttpStatusCode.OK, "{}"));

        Assert.ThrowsAny<UnspokenException>(() => new GoogleServiceAccountTokenProvider(() => key, new HttpClient(http)).GetToken());
        Assert.Empty(http.Requests);
    }

    private static byte[] FromBase64Url(string s)
    {
        var b = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(b + new string('=', (4 - (b.Length % 4)) % 4));
    }
}

public class CliSourceTests
{
    [Fact]
    public void OnePassword_reads_with_the_token_only_in_the_environment()
    {
        var cli = new FakeCli((_, args, _) => new ToolRunner.Result(0, "op-value-1", ""));
        var source = new OnePasswordSource("Dev", OnePasswordSource.ServiceAccountAuth, () => "ops_token", null, cli.Run);

        Assert.Equal("op-value-1", source.GetSecret("Stripe/credential", null));
        Assert.Equal(["read", "op://Dev/Stripe/credential", "--no-newline"], cli.Calls[0].Args);
        Assert.Equal("ops_token", cli.Calls[0].Env["OP_SERVICE_ACCOUNT_TOKEN"]);
        Assert.DoesNotContain(cli.Calls[0].Args, a => a.Contains("ops_token", StringComparison.Ordinal));
    }

    [Fact]
    public void OnePassword_tries_password_then_credential()
    {
        var cli = new FakeCli((_, args, _) => args[1].EndsWith("/password", StringComparison.Ordinal)
            ? new ToolRunner.Result(1, "", "[ERROR] \"password\" isn't a field in the \"Stripe\" item")
            : new ToolRunner.Result(0, "cred-1", ""));

        Assert.Equal("cred-1", new OnePasswordSource("Dev", OnePasswordSource.AppAuth, null, null, cli.Run).GetSecret("Stripe", null));
        Assert.Equal(["op://Dev/Stripe/password", "op://Dev/Stripe/credential"], cli.Calls.Select(c => c.Args[1]));
        Assert.Empty(cli.Calls[0].Env);
    }

    [Fact]
    public void OnePassword_not_signed_in_means_locked()
    {
        var cli = new FakeCli((_, _, _) => new ToolRunner.Result(1, "", "[ERROR] You are not currently signed in."));
        var ex = Assert.ThrowsAny<UnspokenException>(() => new OnePasswordSource("Dev", OnePasswordSource.AppAuth, null, null, cli.Run).GetSecret("x/y", null));
        Assert.Equal(ExitCode.Locked, ex.Code);
    }

    [Fact]
    public void OnePassword_lists_titles_with_vault_when_none_is_set()
    {
        var cli = new FakeCli((_, _, _) => new ToolRunner.Result(0,
            """[{"title":"Stripe","vault":{"name":"Dev"}},{"title":"a/b","vault":{"name":"Dev"}}]""", ""));
        Assert.Equal(["Dev/Stripe"], new OnePasswordSource(null, OnePasswordSource.AppAuth, null, null, cli.Run).ListSecretNames());
    }

    [Fact]
    public void Bitwarden_finds_by_key_with_the_token_in_the_environment()
    {
        var cli = new FakeCli((_, _, _) => new ToolRunner.Result(0,
            """[{"id":"6a4b7c3e-0000-0000-0000-000000000001","key":"DB_URL","value":"bw-value-1"},{"id":"x","key":"OTHER","value":"o-1"}]""", ""));
        var source = new BitwardenSource("proj-1", () => "bws-token", "https://vault.bitwarden.eu", cli.Run);

        Assert.Equal("bw-value-1", source.GetSecret("DB_URL", null));
        Assert.Equal(["secret", "list", "proj-1", "--output", "json"], cli.Calls[0].Args);
        Assert.Equal("bws-token", cli.Calls[0].Env["BWS_ACCESS_TOKEN"]);
        Assert.Equal("https://vault.bitwarden.eu", cli.Calls[0].Env["BWS_SERVER_URL"]);
        Assert.Equal(["DB_URL", "OTHER"], source.ListSecretNames());
    }

    [Fact]
    public void Bitwarden_refuses_ambiguous_keys()
    {
        var cli = new FakeCli((_, _, _) => new ToolRunner.Result(0, """[{"id":"1","key":"K","value":"v-1"},{"id":"2","key":"K","value":"v-2"}]""", ""));
        Assert.ThrowsAny<UnspokenException>(() => new BitwardenSource(null, () => "t", null, cli.Run).GetSecret("K", null));
    }
}

public class WindowsCredentialTests
{
    [Fact]
    public void Decodes_utf16_and_utf8_blobs()
    {
        Assert.Equal("ghp_token-1", WindowsCredentialSource.Decode(Encoding.Unicode.GetBytes("ghp_token-1")));
        Assert.Equal("ghp_token-12", WindowsCredentialSource.Decode(Encoding.UTF8.GetBytes("ghp_token-12")));
        Assert.Equal("pässwörd-1", WindowsCredentialSource.Decode(Encoding.UTF8.GetBytes("pässwörd-1")));
    }

    [Fact]
    public void A_missing_target_is_not_found()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var ex = Assert.ThrowsAny<UnspokenException>(() => new WindowsCredentialSource(null).GetSecret("unspoken-test-" + Guid.NewGuid(), null));
        Assert.Equal(ExitCode.NotFound, ex.Code);
    }
}

public class SourceAddParsingTests
{
    private static SourceConfig Parse(string args) => Unspoken.Cli.SourceCommands.ParseAdd(args.Split(' ')).Config;

    [Fact]
    public void Azure_defaults_to_azure_cli_and_service_principal_needs_all_parts()
    {
        var c = Parse("kv --azure-keyvault my-vault");
        Assert.Equal((SourceConfig.AzureKeyVault, "https://my-vault.vault.azure.net", "azure-cli"), (c.Kind, c.VaultUrl, c.Auth));
        Assert.ThrowsAny<UnspokenException>(() => Parse("kv --azure-keyvault my-vault --auth service-principal --tenant t"));
    }

    [Fact]
    public void HashiCorp_picks_auth_from_the_options_given()
    {
        var token = Parse("hv --hashicorp-vault https://vault.example.com:8200/ui --token-from hv-token --mount kv --kv 1 --namespace ns1");
        Assert.Equal(("https://vault.example.com:8200", "token", "hv-token", "kv", 1, "ns1"),
            (token.VaultUrl, token.Auth, token.ClientSecretRef, token.Mount, token.KvVersion, token.Namespace));

        var approle = Parse("hv --hashicorp-vault https://vault.example.com --role-id r1 --secret-id-from hv-sid");
        Assert.Equal(("approle", "r1", "hv-sid"), (approle.Auth, approle.ClientId, approle.ClientSecretRef));

        Assert.ThrowsAny<UnspokenException>(() => Parse("hv --hashicorp-vault https://vault.example.com"));
        Assert.ThrowsAny<UnspokenException>(() => Parse("hv --hashicorp-vault https://vault.example.com --token-from t --kv 3"));
        Assert.ThrowsAny<UnspokenException>(() => Parse("hv --hashicorp-vault http://vault.example.com --token-from t"));
    }

    [Fact]
    public void Aws_uses_the_cli_unless_an_access_key_is_given()
    {
        Assert.Equal(("eu-west-1", "aws-cli", "dev"), Parse("aws --aws-secrets-manager eu-west-1 --profile dev") is var c ? (c.Region, c.Auth, c.Profile) : default);
        var key = Parse("aws --aws-secrets-manager us-east-1 --access-key-id AKIA1 --secret-key-from aws-sk");
        Assert.Equal(("access-key", "AKIA1", "aws-sk"), (key.Auth, key.ClientId, key.ClientSecretRef));
        Assert.ThrowsAny<UnspokenException>(() => Parse("aws --aws-secrets-manager us-east-1 --auth access-key"));
        Assert.ThrowsAny<UnspokenException>(() => Parse("aws --aws-secrets-manager not/a/region"));
    }

    [Fact]
    public void Gcp_one_password_bitwarden_and_credential_manager()
    {
        Assert.Equal("service-account", Parse("g --gcp-secret-manager my-project-1 --key-from gcp-key").Auth);
        Assert.Equal("metadata", Parse("g --gcp-secret-manager my-project-1 --auth metadata").Auth);

        Assert.Equal(("app", "Dev"), Parse("op --1password --vault Dev") is var app ? (app.Auth, app.OpVault) : default);
        Assert.Equal("service-account", Parse("op --1password --token-from op-token").Auth);
        var connect = Parse("op --1password --connect-host https://op.example.com --token-from op-token");
        Assert.Equal(("connect", "https://op.example.com"), (connect.Auth, connect.VaultUrl));

        var bw = Parse("bw --bitwarden --token-from bws-token --project p1 --server-url https://vault.bitwarden.eu");
        Assert.Equal(("p1", "https://vault.bitwarden.eu", "bws-token"), (bw.Project, bw.VaultUrl, bw.ClientSecretRef));
        Assert.ThrowsAny<UnspokenException>(() => Parse("bw --bitwarden"));

        if (OperatingSystem.IsWindows())
        {
            Assert.Equal("git:*", Parse("wc --windows-credentials --filter git:*").Filter);
        }
    }

    [Theory]
    [InlineData("x")]
    [InlineData("x --azure-keyvault v1 --1password")]
    [InlineData("x --hashicorp-vault https://v --token-from a --key-from b")]
    [InlineData("x --gcp-secret-manager my-project-1 --auth bogus")]
    [InlineData("x --1password --auth bogus")]
    public void Ambiguous_or_invalid_combinations_are_refused(string args) =>
        Assert.Equal(ExitCode.Usage, Assert.ThrowsAny<UnspokenException>(() => Parse(args)).Code);
}

public class ExternalNameTests
{
    [Theory]
    [InlineData("app/db", "app-db")]
    [InlineData("Dev/My Stripe Key", "Dev-My-Stripe-Key")]
    [InlineData("git:https://github.com", "git-https---github.com")]
    [InlineData("DB_URL", "DB_URL")]
    public void External_names_become_valid_local_names(string external, string expected) =>
        Assert.Equal(expected, SecretName.FromExternal(external));

    [Fact]
    public void Unusable_names_are_skipped()
    {
        Assert.Null(SecretName.FromExternal("///"));
        Assert.Null(SecretName.FromExternal(new string('a', 65)));
    }
}
