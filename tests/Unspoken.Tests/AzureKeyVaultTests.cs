using System.Net;
using System.Text;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

internal sealed class FakeHttp : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, (HttpStatusCode Status, string Body)> _respond;

    public FakeHttp(Func<HttpRequestMessage, (HttpStatusCode, string)> respond) => _respond = respond;

    public List<(HttpMethod Method, string Url, string? Auth, string? Body, Dictionary<string, string> Headers)> Requests { get; } = [];

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult();
        Requests.Add((request.Method, request.RequestUri!.ToString(), request.Headers.Authorization?.ToString(), body,
            request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value))));
        var (status, json) = _respond(request);
        return new HttpResponseMessage(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(Send(request, cancellationToken));
}

internal sealed class StaticToken(string token = "test-token") : IAccessTokenProvider
{
    public int Calls { get; private set; }

    public string GetToken()
    {
        Calls++;
        return token;
    }
}

internal sealed class FakeSource(Dictionary<string, string> secrets) : ISecretSource
{
    public int Fetches { get; private set; }

    public string GetSecret(string name, string? version)
    {
        Fetches++;
        return secrets.TryGetValue(name, out var v) ? v : throw new UnspokenException($"Secret '{name}' not found.", ExitCode.NotFound);
    }

    public IReadOnlyList<string> ListSecretNames() => secrets.Keys.ToList();
}

public class AzureKeyVaultTests
{
    [Fact]
    public void Gets_a_secret_with_a_bearer_token()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"value":"kv-secret-value","id":"x"}"""));
        var kv = new AzureKeyVaultSource("myvault", new StaticToken(), new HttpClient(http));

        Assert.Equal("kv-secret-value", kv.GetSecret("db-password", null));
        Assert.Equal("https://myvault.vault.azure.net/secrets/db-password?api-version=7.5", http.Requests[0].Url);
        Assert.Equal("Bearer test-token", http.Requests[0].Auth);

        kv.GetSecret("db-password", "abc123");
        Assert.Contains("/secrets/db-password/abc123?", http.Requests[1].Url, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, ExitCode.Denied, "Key Vault Secrets User")]
    [InlineData(HttpStatusCode.Unauthorized, ExitCode.Denied, "Key Vault Secrets User")]
    [InlineData(HttpStatusCode.NotFound, ExitCode.NotFound, "not found")]
    public void Errors_map_to_helpful_messages(HttpStatusCode status, ExitCode code, string message)
    {
        var kv = new AzureKeyVaultSource("myvault", new StaticToken(), new HttpClient(new FakeHttp(_ => (status, "{}"))));

        var ex = Assert.ThrowsAny<UnspokenException>(() => kv.GetSecret("x", null));

        Assert.Equal(code, ex.Code);
        Assert.Contains(message, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Listing_follows_paging_and_skips_certificate_and_disabled_secrets()
    {
        var http = new FakeHttp(r => r.RequestUri!.ToString().Contains("page2", StringComparison.Ordinal)
            ? (HttpStatusCode.OK, """{"value":[{"id":"https://myvault.vault.azure.net/secrets/c"}],"nextLink":null}""")
            : (HttpStatusCode.OK, """
                {"value":[
                  {"id":"https://myvault.vault.azure.net/secrets/a","attributes":{"enabled":true}},
                  {"id":"https://myvault.vault.azure.net/secrets/cert","managed":true},
                  {"id":"https://myvault.vault.azure.net/secrets/off","attributes":{"enabled":false}}],
                 "nextLink":"https://myvault.vault.azure.net/secrets?page2"}
                """));
        var kv = new AzureKeyVaultSource("myvault", new StaticToken(), new HttpClient(http));

        Assert.Equal(["a", "c"], kv.ListSecretNames());
    }

    [Fact]
    public void Paging_links_to_other_hosts_are_refused()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"value":[],"nextLink":"https://evil.example/steal"}"""));
        var kv = new AzureKeyVaultSource("myvault", new StaticToken(), new HttpClient(http));

        Assert.Throws<UnspokenException>(() => kv.ListSecretNames());
        Assert.Single(http.Requests); // the token never went to evil.example
    }

    [Theory]
    [InlineData("my-vault", "https://my-vault.vault.azure.net")]
    [InlineData("https://My-Vault.vault.azure.net/", "https://my-vault.vault.azure.net")]
    [InlineData("https://x.vault.azure.cn", "https://x.vault.azure.cn")]
    public void Vault_urls_are_normalized(string input, string expected) =>
        Assert.Equal(expected, AzureKeyVaultSource.NormalizeVaultUrl(input));

    [Theory]
    [InlineData("http://my-vault.vault.azure.net")]
    [InlineData("https://evil.example")]
    [InlineData("https://vault.azure.net.evil.example")]
    [InlineData("x")]
    public void Non_key_vault_urls_are_rejected(string input) =>
        Assert.Throws<UnspokenException>(() => AzureKeyVaultSource.NormalizeVaultUrl(input));

    [Theory]
    [InlineData("myvault", "https://vault.azure.net")]
    [InlineData("https://x.vault.azure.cn", "https://vault.azure.cn")]
    public void Token_audience_matches_the_cloud(string vault, string resource) =>
        Assert.Equal(resource, AzureKeyVaultSource.ResourceFor(vault));

    [Fact]
    public void Service_principal_uses_client_credentials_and_caches_the_token()
    {
        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"access_token":"sp-token","expires_in":3600}"""));
        var secretReads = 0;
        var provider = new ServicePrincipalTokenProvider("https://vault.azure.net", "tenant-1", "client-1", () =>
        {
            secretReads++;
            return "client-secret-value";
        }, new HttpClient(http));

        Assert.Equal("sp-token", provider.GetToken());
        Assert.Equal("sp-token", provider.GetToken());

        Assert.Single(http.Requests);
        Assert.Equal(1, secretReads);
        Assert.Equal("https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token", http.Requests[0].Url);
        Assert.Contains("grant_type=client_credentials", http.Requests[0].Body, StringComparison.Ordinal);
        Assert.Contains("scope=https%3A%2F%2Fvault.azure.net%2F.default", http.Requests[0].Body, StringComparison.Ordinal);
    }

    [Fact]
    public void Managed_identity_calls_imds_with_the_metadata_header()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT") is not null)
        {
            return; // running inside an Azure host
        }

        var http = new FakeHttp(_ => (HttpStatusCode.OK, """{"access_token":"mi-token","expires_in":"3600"}"""));
        var provider = new ManagedIdentityTokenProvider("https://vault.azure.net", "client-x", new HttpClient(http));

        Assert.Equal("mi-token", provider.GetToken());
        Assert.StartsWith("http://169.254.169.254/metadata/identity/oauth2/token", http.Requests[0].Url, StringComparison.Ordinal);
        Assert.Contains("client_id=client-x", http.Requests[0].Url, StringComparison.Ordinal);
        Assert.Equal("true", http.Requests[0].Headers["Metadata"]);
    }

    [Theory]
    [InlineData("kv/db-password", "kv", "db-password", null)]
    [InlineData("kv/db-password@v1", "kv", "db-password", "v1")]
    public void Link_references_parse(string reference, string source, string external, string? version) =>
        Assert.Equal((source, external, version), SourceCommands.ParseReference(reference));
}

public class LinkedSecretTests
{
    private static (SecretBroker Broker, FakeSource Source) Setup(TestHome home, bool sensitive = false)
    {
        var broker = BrokerFactory.Unlocked(home);
        var source = new FakeSource(new Dictionary<string, string> { ["prod-db-password"] = "akv-value-123456" });
        broker.SourceFactory = (_, _) => source;
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetSource("kv", new SourceConfig { VaultUrl = "https://company-secrets.vault.azure.net" });
            v.Link("prod-db", "kv", "prod-db-password", null, ["prod"], sensitive: sensitive);
        });
        return (broker, source);
    }

    [Fact]
    public void Linked_secret_is_fetched_at_run_time_and_redacted()
    {
        using var home = new TestHome();
        var (broker, source) = Setup(home);

        var run = broker.PrepareRun("copilot", [new("PGPASSWORD", "prod-db")], [], "psql");

        Assert.Equal("akv-value-123456", run.Environment["PGPASSWORD"]);
        Assert.Contains(run.Redactions, r => r.Value == "akv-value-123456");
        Assert.Equal(1, source.Fetches);
    }

    [Fact]
    public void Nothing_is_fetched_before_approval()
    {
        using var home = new TestHome();
        var (broker, source) = Setup(home, sensitive: true);

        Assert.Throws<ApprovalRequiredException>(() => broker.PrepareRun("copilot", [new("P", "prod-db")], [], "psql"));
        Assert.Equal(0, source.Fetches);
    }

    [Fact]
    public void Links_and_sources_are_encrypted_and_values_are_not_stored()
    {
        using var home = new TestHome();
        Setup(home);

        var file = File.ReadAllText(home.Paths.VaultFile);
        Assert.DoesNotContain("company-secrets", file, StringComparison.Ordinal);
        Assert.DoesNotContain("prod-db-password", file, StringComparison.Ordinal);
    }

    [Fact]
    public void Linked_secrets_show_where_they_live_and_block_source_removal()
    {
        using var home = new TestHome();
        var (broker, _) = Setup(home);

        using var vault = broker.OpenVault(writable: true);
        Assert.Equal("kv:prod-db-password", vault.Find("prod-db")!.LinkedTo);
        Assert.Throws<UnspokenException>(() => vault.RemoveSource("kv"));
        Assert.Throws<UnspokenException>(() => vault.GetValueForInjection("prod-db"));
    }

    [Fact]
    public void Too_short_external_values_are_refused()
    {
        using var home = new TestHome();
        var broker = BrokerFactory.Unlocked(home);
        broker.SourceFactory = (_, _) => new FakeSource(new Dictionary<string, string> { ["pin"] = "12" });
        BrokerFactory.WithVault(broker, v =>
        {
            v.SetSource("kv", new SourceConfig { VaultUrl = "https://x.vault.azure.net" });
            v.Link("pin", "kv", "pin", null);
        });

        Assert.ThrowsAny<UnspokenException>(() => broker.PrepareRun("x", [new("P", "pin")], [], "x"));
    }
}
