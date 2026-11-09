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

    private static IEnumerable<string> Variants(string value)
    {
        yield return value;
        yield return Convert.ToBase64String(Encoding.UTF8.GetBytes(value));
        yield return Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).TrimEnd('=');
        yield return Uri.EscapeDataString(value);
    }
}
