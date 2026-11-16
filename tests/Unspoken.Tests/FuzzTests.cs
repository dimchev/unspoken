using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Unspoken.Cli;
using Unspoken.Core;
using static Unspoken.Tests.Mutate;

namespace Unspoken.Tests;

/// <summary>
/// Seeded fuzzing of every parser that reads untrusted or user-editable input. A failure message names the seed and
/// iteration, so it reproduces exactly.
/// </summary>
public class FuzzTests
{
    // Lone surrogates become U+FFFD on disk instead of failing the write.
    private static readonly Encoding Lenient = new UTF8Encoding(false);

    [Fact]
    public void The_redactor_never_leaks_a_secret_however_the_output_is_chunked()
    {
        var rng = new Random(Seed);
        const string alphabet = "xyz019-";
        for (var iteration = 0; iteration < 2000; iteration++)
        {
            string Word(int min, int max) => new([.. Enumerable.Range(0, rng.Next(min, max)).Select(_ => alphabet[rng.Next(alphabet.Length)])]);

            // Secrets that overlap: prefixes and suffixes of each other are the hard cases.
            var values = new List<string> { Word(6, 16) };
            while (values.Count < rng.Next(1, 5))
            {
                var other = values[rng.Next(values.Count)];
                values.Add(rng.Next(3) switch
                {
                    0 => other + Word(1, 6),
                    1 => Word(1, 6) + other,
                    _ => Word(6, 16),
                });
            }

            var secrets = values.Distinct().Select((v, i) => new KeyValuePair<string, string>($"s{i}", v)).ToList();
            var text = new StringBuilder();
            for (var parts = rng.Next(1, 12); parts > 0; parts--)
            {
                var value = secrets[rng.Next(secrets.Count)].Value;
                text.Append(rng.Next(3) switch
                {
                    0 => value,
                    1 => value[..rng.Next(1, value.Length)], // a prefix that must be released, not swallowed
                    _ => Word(0, 8) + " ",
                });
            }

            var input = text.ToString();
            var writer = new StringWriter();
            var redactor = new StreamRedactor(writer, secrets);
            for (var at = 0; at < input.Length;)
            {
                var size = Math.Min(rng.Next(1, 10), input.Length - at);
                redactor.Write(input.AsSpan(at, size));
                at += size;
            }

            redactor.Flush();
            var output = writer.ToString();
            var whole = StreamRedactor.Redact(input, secrets);
            var context = $"seed {Seed}, iteration {iteration}: input '{input}', secrets [{string.Join(", ", secrets.Select(s => s.Value))}]";
            Assert.True(output == whole, $"chunked '{output}' != whole '{whole}' ({context})");
            foreach (var (_, value) in secrets)
            {
                Assert.False(output.Contains(value, StringComparison.Ordinal), $"'{value}' leaked in '{output}' ({context})");
            }
        }
    }

    [Fact]
    public void Cbor_and_authenticator_data_parsers_reject_garbage_cleanly()
    {
        var rng = new Random(Seed);
        using var ec = new FakeAuthenticator(rsa: false);
        using var rsa = new FakeAuthenticator(rsa: true);
        byte[][] valid = [ec.Cose(), rsa.Cose(), ec.RegistrationAuthData()];
        byte[][] crafted =
        [
            [],
            [0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // byte string of 2^64-1 bytes
            [0x5A, 0x7F, 0xFF, 0xFF, 0xFF], // 2 GB byte string
            [0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // unsigned beyond long
            [0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // negative beyond long
            [0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // array claiming 2^64-1 items
            [0xBB, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // map claiming 2^63-1 pairs
            [.. Enumerable.Repeat((byte)0x81, 10_000), 0x00], // deep nesting
            [.. Enumerable.Repeat((byte)0xC6, 10_000), 0x00], // deep tags
            [0xA1, 0xF6, 0x00], // null map key
            [0x5F], [0xFF], [0xF8, 0x20], // indefinite length, break, simple value
        ];

        void Check(byte[] data, string what)
        {
            try
            {
                _ = new MiniCbor(data).ReadValue();
            }
            catch (FormatException)
            {
            }

            try
            {
                _ = WebAuthnVerifier.CoseToPublicKey(data);
            }
            catch (FormatException)
            {
            }

            byte[] authData = [.. new byte[32], 0x45, 0, 0, 0, 1, .. new byte[16], 0, 2, 0xAB, 0xCD, .. data];
            try
            {
                _ = WebAuthnVerifier.ParseAuthenticatorData(authData);
            }
            catch (FormatException)
            {
            }

            Assert.False(WebAuthnVerifier.VerifyAssertion("ES256", ec.Cose(), data, new byte[32], data, requireUserVerification: false), what);
            _ = WebAuthnVerifier.UnwrapCborByteString(data);
        }

        foreach (var (data, i) in crafted.Select((d, i) => (d, i)))
        {
            Check(data, $"crafted input {i}");
        }

        for (var iteration = 0; iteration < 3000; iteration++)
        {
            var data = (byte[])valid[rng.Next(valid.Length)].Clone();
            switch (rng.Next(4))
            {
                case 0: data = data[..rng.Next(data.Length)]; break;
                case 1: data[rng.Next(data.Length)] = (byte)rng.Next(256); break;
                case 2: data[rng.Next(data.Length)] ^= (byte)(1 << rng.Next(8)); break;
                default: data = RandomNumberGenerator.GetBytes(rng.Next(0, 80)); break;
            }

            Check(data, $"seed {Seed}, iteration {iteration}: {Convert.ToHexString(data)}");
        }
    }

    [Fact]
    public async Task The_mcp_server_answers_any_malformed_message_without_internal_errors_or_leaks()
    {
        using var home = new TestHome();
        const string value = "fuzz-secret-value-7781";
        var broker = BrokerFactory.Unlocked(home, ("db", value, ["prod"], true));
        var rng = new Random(Seed);
        string[] valid =
        [
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fuzz","version":"1"}}}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":3,"method":"ping"}""",
            """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unspoken_list","arguments":{"tag":"prod"}}}""",
            """{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"unspoken_status","arguments":{}}}""",
        ];
        string[] crafted =
        [
            new string('[', 5000), "\"\\ud800\"", "{\"jsonrpc\":\"2.0\",\"id\":{\"a\":[1]},\"method\":\"ping\"}",
            "{\"id\":1e999,\"method\":\"ping\"}", "{\"id\":1,\"method\":\"tools/call\",\"params\":[]}", "\u0000", "{}", "[]", "null",
        ];

        for (var batch = 0; batch < 40; batch++)
        {
            var lines = new List<string>(crafted);
            for (var i = 0; i < 50; i++)
            {
                var line = valid[rng.Next(valid.Length)];
                lines.Add(rng.Next(2) == 0 ? MutateJson(rng, line) : MutateText(rng, line));
            }

            var output = new StringWriter();
            await new McpServer(broker, "fuzz", new StringReader(string.Join("\n", lines.Select(l => l.Replace('\n', ' '))) + "\n"), output).RunAsync();
            foreach (var response in output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var context = $"seed {Seed}, batch {batch}: {response}";
                var message = JsonNode.Parse(response)!.AsObject();
                Assert.True(message["jsonrpc"]?.GetValue<string>() == "2.0", context);
                Assert.True(message.ContainsKey("result") ^ message.ContainsKey("error"), context);
                Assert.True(message["error"]?["code"]?.GetValue<int>() != -32603, context);
                Assert.DoesNotContain(value, response, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void Dotenv_parsing_never_throws_and_round_trips_quoted_values()
    {
        var rng = new Random(Seed);
        const string chars = "AZaz09_=#'\" \t\\$.-\u00e9";
        for (var iteration = 0; iteration < 2000; iteration++)
        {
            var garbage = Enumerable.Range(0, rng.Next(1, 6))
                .Select(_ => new string([.. Enumerable.Range(0, rng.Next(0, 30)).Select(_ => chars[rng.Next(chars.Length)])])).ToList();
            foreach (var (key, _) in DotEnv.Parse(garbage))
            {
                Assert.True(key.Length > 0 && key == key.Trim() && !key.Contains('='), $"seed {Seed}, iteration {iteration}: key '{key}'");
            }

            var name = "K" + rng.Next(1000);
            var raw = new string([.. Enumerable.Range(0, rng.Next(0, 20)).Select(_ => chars[rng.Next(chars.Length)])]).Trim();
            var line = (rng.Next(2) == 0 ? "export " : "") + $"{name} = \"{raw}\"";
            Assert.Equal((name, raw), DotEnv.Parse([line]).Single());
        }
    }

    [Fact]
    public void A_corrupt_config_file_falls_back_to_defaults()
    {
        using var home = new TestHome();
        var rng = new Random(Seed);
        ConfigStore.Save(home.Paths, new UnspokenConfig());
        var valid = File.ReadAllText(home.Paths.ConfigFile);
        for (var iteration = 0; iteration < 500; iteration++)
        {
            var content = rng.Next(3) switch
            {
                0 => MutateJson(rng, valid),
                1 => MutateText(rng, valid),
                _ => Convert.ToBase64String(RandomNumberGenerator.GetBytes(rng.Next(0, 40))),
            };
            File.WriteAllText(home.Paths.ConfigFile, content, Lenient);
            var ex = Record.Exception(() => ConfigStore.Load(home.Paths));
            Assert.True(ex is null, $"seed {Seed}, iteration {iteration}: {content} -> {ex}");
        }
    }

    [Fact]
    public void A_tampered_audit_log_is_reported_not_thrown()
    {
        using var home = new TestHome();
        var rng = new Random(Seed);
        var log = new AuditLog(home.Paths);
        log.Record("set", ok: true, secret: "db");
        log.Record("run", ok: true, secret: "db", detail: "cmd=psql");
        log.Record("get", ok: false, secret: "api");
        var lines = File.ReadAllLines(home.Paths.AuditFile);
        for (var iteration = 0; iteration < 500; iteration++)
        {
            var damaged = (string[])lines.Clone();
            var at = rng.Next(damaged.Length);
            damaged[at] = rng.Next(2) == 0 ? MutateJson(rng, damaged[at]) : MutateText(rng, damaged[at]);
            File.WriteAllLines(home.Paths.AuditFile, damaged, Lenient);

            var ex = Record.Exception(() =>
            {
                _ = log.ReadAll();
                var bad = log.Verify();
                Assert.True(bad is null || bad <= damaged.Length);
            });
            Assert.True(ex is null, $"seed {Seed}, iteration {iteration}: {damaged[at]} -> {ex}");
        }
    }
}
