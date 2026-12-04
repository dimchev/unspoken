using System.Text;

namespace Unspoken.Core;

/// <summary>
/// Streaming find-and-replace that masks secret values (raw, Base64 and URL-encoded forms) in text,
/// including when a value is split across chunk boundaries. Holds back only the minimum tail needed.
/// </summary>
public sealed class StreamRedactor
{
    private readonly (string Pattern, string Replacement)[] _patterns;
    private readonly TextWriter _output;
    private readonly StringBuilder _pending = new();
    private readonly Lock _gate = new();

    public StreamRedactor(TextWriter output, IEnumerable<KeyValuePair<string, string>> secrets)
    {
        _output = output;
        _patterns = secrets
            .SelectMany(s => Variants(s.Value).Select(v => (Pattern: v, Replacement: $"[unspoken:{s.Key}]")))
            .Where(p => p.Pattern.Length >= SecretName.MinValueLength)
            .DistinctBy(p => p.Pattern, StringComparer.Ordinal)
            .OrderByDescending(p => p.Pattern.Length)
            .ToArray();
    }

    public static string Redact(string text, IEnumerable<KeyValuePair<string, string>> secrets)
    {
        using var writer = new StringWriter();
        var redactor = new StreamRedactor(writer, secrets);
        redactor.Write(text);
        redactor.Flush();
        return writer.ToString();
    }

    public void Write(ReadOnlySpan<char> chunk)
    {
        lock (_gate)
        {
            _pending.Append(chunk);
            Drain(final: false);
        }
    }

    public void Flush()
    {
        lock (_gate)
        {
            Drain(final: true);
            _output.Flush();
        }
    }

    private void Drain(bool final)
    {
        var text = _pending.ToString();
        var emit = new StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            var remaining = text.Length - i;
            string? replacement = null;
            var matchLength = 0;
            var mustWait = false;

            // Patterns are longest-first: if a longer one might still match, wait instead of
            // committing to a shorter match that would leak the rest of the longer secret.
            foreach (var (pattern, repl) in _patterns)
            {
                if (remaining >= pattern.Length)
                {
                    if (string.CompareOrdinal(text, i, pattern, 0, pattern.Length) == 0)
                    {
                        replacement = repl;
                        matchLength = pattern.Length;
                        break;
                    }
                }
                else if (!final && string.CompareOrdinal(text, i, pattern, 0, remaining) == 0)
                {
                    mustWait = true;
                    break;
                }
            }

            if (mustWait)
            {
                break;
            }

            if (replacement is not null)
            {
                emit.Append(replacement);
                i += matchLength;
            }
            else
            {
                emit.Append(text[i]);
                i++;
            }
        }

        _pending.Clear();
        _pending.Append(text, i, text.Length - i);
        if (emit.Length > 0)
        {
            _output.Write(emit.ToString());
        }
    }

    /// <summary>Shortest encoded fragment we mask on its own (shorter ones would mask ordinary text).</summary>
    private const int MinFragmentLength = 8;

    /// <summary>
    /// Forms a value commonly takes in program output: raw, Base64 / Base64url at any byte offset (e.g. inside
    /// "Basic base64(user:token)"), URL-encoded, hex and JSON-escaped.
    /// </summary>
    internal static IEnumerable<string> Variants(string value)
    {
        yield return value;
        yield return Uri.EscapeDataString(value);
        var json = System.Text.Json.JsonEncodedText.Encode(value).ToString();
        if (json != value)
        {
            yield return json;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        yield return Convert.ToHexStringLower(bytes);
        yield return Convert.ToHexString(bytes);

        foreach (var b64 in Base64Forms(bytes))
        {
            yield return b64;
            yield return b64.Replace('+', '-').Replace('/', '_');
        }
    }

    private static IEnumerable<string> Base64Forms(byte[] bytes)
    {
        var full = Convert.ToBase64String(bytes);
        yield return full;
        yield return full.TrimEnd('=');

        // Embedded in a longer byte stream, the value starts at offset 0, 1 or 2 of a 3-byte group. The 4-character
        // groups that also hold neighbouring bytes differ; the groups in between are always the same. Mask those.
        for (var offset = 0; offset < 3; offset++)
        {
            var shifted = new byte[offset + bytes.Length];
            bytes.CopyTo(shifted, offset);
            var encoded = Convert.ToBase64String(shifted);
            var start = offset == 0 ? 0 : 4;
            var end = shifted.Length % 3 == 0 ? encoded.Length : encoded.Length - 4;
            if (end - start >= MinFragmentLength)
            {
                yield return encoded[start..end];
            }
        }
    }
}
