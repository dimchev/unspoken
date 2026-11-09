using System.Text;
using Unspoken.Core;

namespace Unspoken.Tests;

public class RedactorTests
{
    private static readonly KeyValuePair<string, string>[] Secrets =
    [
        new("short", "abcd1234"),
        new("long", "abcd1234-and-more"),
        new("token", "tok_9f8e7d6c"),
    ];

    [Fact]
    public void Replaces_secret_values_with_their_names()
    {
        var output = StreamRedactor.Redact("connecting with tok_9f8e7d6c ...", Secrets);
        Assert.Equal("connecting with [unspoken:token] ...", output);
    }

    [Fact]
    public void Catches_secrets_split_across_chunks()
    {
        var writer = new StringWriter();
        var redactor = new StreamRedactor(writer, Secrets);
        foreach (var c in "key=tok_9f8e7d6c;")
        {
            redactor.Write([c]);
        }

        redactor.Flush();
        Assert.Equal("key=[unspoken:token];", writer.ToString());
    }

    [Fact]
    public void Prefers_the_longer_secret_when_one_is_a_prefix_of_another()
    {
        var writer = new StringWriter();
        var redactor = new StreamRedactor(writer, Secrets);
        redactor.Write("x abcd1234");      // could be 'short' or the start of 'long'
        redactor.Write("-and-more y");
        redactor.Flush();

        Assert.Equal("x [unspoken:long] y", writer.ToString());
    }

    [Fact]
    public void Releases_held_back_text_on_flush()
    {
        var writer = new StringWriter();
        var redactor = new StreamRedactor(writer, Secrets);
        redactor.Write("ends with tok_9");
        Assert.Equal("ends with ", writer.ToString()); // possible secret prefix held back

        redactor.Flush();
        Assert.Equal("ends with tok_9", writer.ToString());
    }

    [Fact]
    public void Redacts_base64_and_url_encoded_forms()
    {
        var secret = new KeyValuePair<string, string>("pw", "p@ss w/rd+1");
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(secret.Value));
        var url = Uri.EscapeDataString(secret.Value);

        var output = StreamRedactor.Redact($"basic {b64} url {url}", [secret]);

        Assert.Equal("basic [unspoken:pw] url [unspoken:pw]", output);
    }

    [Fact]
    public void Passes_text_through_untouched_when_nothing_matches()
    {
        const string text = "nothing secret here\nline 2\r\n";
        Assert.Equal(text, StreamRedactor.Redact(text, Secrets));
    }
}
