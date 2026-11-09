using Unspoken.Core;

namespace Unspoken.Cli;

internal sealed class ParsedArgs
{
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.Ordinal)
    {
        ["-e"] = "--env",
        ["-t"] = "--tag",
        ["-y"] = "--yes",
        ["-n"] = "--last",
        ["-H"] = "--header",
        ["-i"] = "--include",
    };

    public List<string> Positionals { get; } = [];
    public List<string> Rest { get; } = [];
    private Dictionary<string, List<string>> Options { get; } = new(StringComparer.Ordinal);
    private HashSet<string> Flags { get; } = new(StringComparer.Ordinal);

    public bool Has(string flag) => Flags.Contains(flag);

    public string? Get(string option) => Options.TryGetValue(option, out var v) ? v[^1] : null;

    /// <summary>All values, with comma-separated values split ("--tag a,b --tag c" -> a, b, c).</summary>
    public List<string> GetAll(string option) =>
        Options.TryGetValue(option, out var v)
            ? v.SelectMany(x => x.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList()
            : [];

    /// <summary>All values exactly as given (for values that may contain commas, e.g. HTTP headers).</summary>
    public List<string> GetAllRaw(string option) => Options.TryGetValue(option, out var v) ? [.. v] : [];

    /// <param name="restStartsAtFirstPositional">For 'run': the first non-option token starts the child command.</param>
    public static ParsedArgs Parse(IReadOnlyList<string> args, string[] valueOptions, string[] flags, bool restStartsAtFirstPositional = false)
    {
        var result = new ParsedArgs();
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                result.Rest.AddRange(args.Skip(i + 1));
                break;
            }

            if (arg.Length > 1 && arg[0] == '-')
            {
                var key = arg;
                string? inline = null;
                var eq = arg.IndexOf('=', StringComparison.Ordinal);
                if (arg.StartsWith("--", StringComparison.Ordinal) && eq > 0)
                {
                    key = arg[..eq];
                    inline = arg[(eq + 1)..];
                }

                key = Aliases.GetValueOrDefault(key, key);
                if (valueOptions.Contains(key))
                {
                    var value = inline ?? (i + 1 < args.Count
                        ? args[++i]
                        : throw new UnspokenException($"Option {key} needs a value.", ExitCode.Usage));
                    if (!result.Options.TryGetValue(key, out var list))
                    {
                        result.Options[key] = list = [];
                    }

                    list.Add(value);
                }
                else if (inline is null && flags.Contains(key))
                {
                    result.Flags.Add(key);
                }
                else
                {
                    throw new UnspokenException($"Unknown option '{key}'. Run 'unspoken help'.", ExitCode.Usage);
                }

                continue;
            }

            if (restStartsAtFirstPositional)
            {
                result.Rest.AddRange(args.Skip(i));
                break;
            }

            result.Positionals.Add(arg);
        }

        return result;
    }
}
