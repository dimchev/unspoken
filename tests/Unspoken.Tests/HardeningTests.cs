using System.Text;
using Unspoken.Core;
using Xunit;

namespace Unspoken.Tests;

/// <summary>Regression tests for the 2026-12 review fixes.</summary>
public class KeyRotationTests
{
    [Fact]
    public void Unlocking_replaces_the_data_key_and_keeps_every_secret()
    {
        using var home = new TestHome();
        var oldKey = home.CreateVault(("api", "value-1234567890"));

        var newKey = SecretVault.UnwrapAndRotateKey(home.Paths, TestHome.Password);

        Assert.NotEqual(oldKey, newKey);
        var ex = Assert.Throws<UnspokenException>(() => SecretVault.Open(home.Paths, oldKey, writable: false));
        Assert.Equal(ExitCode.Locked, ex.Code);
        using var vault = SecretVault.Open(home.Paths, newKey, writable: false);
        Assert.Equal("value-1234567890", vault.GetValueForInjection("api"));
    }

    [Fact]
    public void Changing_the_password_also_replaces_the_data_key()
    {
        using var home = new TestHome();
        var oldKey = home.CreateVault(("api", "value-1234567890"));

        SecretVault.ChangePassword(home.Paths, TestHome.Password, "another long password");

        Assert.Throws<UnspokenException>(() => SecretVault.Open(home.Paths, oldKey, writable: false));
        Assert.Throws<UnspokenException>(() => SecretVault.UnwrapKey(home.Paths, TestHome.Password));
        var key = SecretVault.UnwrapKey(home.Paths, "another long password");
        using var vault = SecretVault.Open(home.Paths, key, writable: false);
        Assert.Equal("value-1234567890", vault.GetValueForInjection("api"));
    }

    [Fact]
    public void A_wrong_password_rotates_nothing()
    {
        using var home = new TestHome();
        var key = home.CreateVault(("api", "value-1234567890"));
        var before = File.ReadAllBytes(home.Paths.VaultFile);

        Assert.Throws<UnspokenException>(() => SecretVault.UnwrapAndRotateKey(home.Paths, "wrong password"));

        Assert.Equal(before, File.ReadAllBytes(home.Paths.VaultFile));
        using var vault = SecretVault.Open(home.Paths, key, writable: false);
    }
}

public class HttpPlacementTests
{
    private const string Value = "ghp_token_1234567890";

    private static SecretBroker Setup(TestHome home, bool inBody = false)
    {
        var broker = BrokerFactory.Unlocked(home, ("github", Value, ["dev"], false));
        BrokerFactory.WithVault(broker, v =>
        {
            v.AllowHost("github", "api.github.com");
            v.SetAllowInBody("github", inBody);
        });
        return broker;
    }

    [Fact]
    public void Secrets_go_in_headers_by_default()
    {
        using var home = new TestHome();
        var broker = Setup(home);

        var (request, _) = broker.PrepareHttp("copilot", new BrokeredRequest
        {
            Method = "GET", Url = "https://api.github.com/user",
            Headers = new Dictionary<string, string> { ["X-Token"] = "{{secret:github}}" },
            Auth = new HttpAuth("bearer", "github"),
        });

        Assert.Equal(Value, request.Headers.Authorization!.Parameter);
    }

    [Theory]
    [InlineData("https://api.github.com/gists", "{\"files\":{\"a.txt\":{\"content\":\"{{secret:github}}\"}}}", null)]
    [InlineData("https://api.github.com/repos/x/y/issues", null, "{{secret:github}}")]
    [InlineData("https://api.github.com/search?q={{secret:github}}", null, null)]
    public void Secrets_in_the_url_or_body_need_the_opt_in(string url, string? json, string? body)
    {
        using var home = new TestHome();
        var request = new BrokeredRequest
        {
            Method = "POST", Url = url, Body = body, Json = json is null ? null : System.Text.Json.Nodes.JsonNode.Parse(json),
        };

        var ex = Assert.Throws<UnspokenException>(() => Setup(home).PrepareHttp("copilot", request));
        Assert.Equal(ExitCode.Denied, ex.Code);
        Assert.Contains("--in-body", ex.Message, StringComparison.Ordinal);

        using var home2 = new TestHome();
        Setup(home2, inBody: true).PrepareHttp("copilot", request); // allowed once the human opted in
    }

    [Fact]
    public void An_http_approval_is_bound_to_the_body_too()
    {
        var a = new BrokeredRequest { Method = "POST", Url = "https://x/a", Body = "amount=1" };
        var b = new BrokeredRequest { Method = "POST", Url = "https://x/a", Body = "amount=1000" };

        Assert.NotEqual(ApprovalScope.ForHttp(a.Method, a.Url, HttpBroker.ContentTemplate(a)),
            ApprovalScope.ForHttp(b.Method, b.Url, HttpBroker.ContentTemplate(b)));
        Assert.Contains("amount=1000", HttpBroker.Describe(b), StringComparison.Ordinal);
    }
}

public class ApprovalDisplayTests
{
    [Fact]
    public void Long_commands_are_marked_and_cannot_be_reviewed()
    {
        var padded = "select 1 " + new string(' ', 5000) + "; drop table orders";

        var text = ApprovalScope.Display("psql", ["-c", padded]);

        Assert.True(ApprovalScope.IsTooLongToReview(text));
        Assert.False(ApprovalScope.IsTooLongToReview(ApprovalScope.Display("psql", ["-c", "select 1"])));
    }

    [Fact]
    public void Commands_up_to_the_limit_are_shown_in_full_with_the_folder()
    {
        var arg = new string('x', 1000) + "TAIL";

        var text = ApprovalScope.Display("python", ["-c", arg], "/work");

        Assert.Contains("TAIL", text, StringComparison.Ordinal);
        Assert.Contains("(in ", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Escape_and_bidi_characters_are_neutralised()
    {
        var text = ApprovalScope.Clean("echo safe\u001b[2K\rrm -rf / ‮evil");

        Assert.DoesNotContain('\u001b', text);
        Assert.DoesNotContain('\r', text);
        Assert.DoesNotContain('‮', text);
    }
}

public class RedactionVariantTests
{
    private const string Token = "s3cr3t-T0ken-abcdefghij";

    [Theory]
    [InlineData("alice:")]
    [InlineData("bo:")]
    [InlineData("x:")]
    [InlineData("")]
    public void Base64_inside_basic_auth_is_masked_at_any_offset(string user)
    {
        var header = "Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(user + Token));

        var output = StreamRedactor.Redact(header, [new("tok", Token)]);

        Assert.Contains("[unspoken:tok]", output, StringComparison.Ordinal);
        // What stays visible is the username's part plus at most one 4-character group at each edge of the token.
        var visible = output["Authorization: Basic ".Length..].Replace("[unspoken:tok]", "", StringComparison.Ordinal);
        Assert.True(visible.Length <= (user.Length + 2) / 3 * 4 + 8, visible);
    }

    [Fact]
    public void Hex_json_and_base64url_forms_are_masked()
    {
        var bytes = Encoding.UTF8.GetBytes(Token + "\"/+?");
        var value = Token + "\"/+?";
        foreach (var form in new[]
                 {
                     Convert.ToHexStringLower(bytes), Convert.ToHexString(bytes),
                     System.Text.Json.JsonEncodedText.Encode(value).ToString(),
                     Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('='),
                 })
        {
            var output = StreamRedactor.Redact($"before {form} after", [new("tok", value)]);
            Assert.DoesNotContain(form, output, StringComparison.Ordinal);
            Assert.Contains("[unspoken:tok]", output, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Split_across_chunks_still_works_for_encoded_forms()
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes("user:" + Token));
        using var writer = new StringWriter();
        var redactor = new StreamRedactor(writer, [new("tok", Token)]);
        foreach (var c in encoded)
        {
            redactor.Write([c]);
        }

        redactor.Flush();
        Assert.Contains("[unspoken:tok]", writer.ToString(), StringComparison.Ordinal);
    }
}
