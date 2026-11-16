using System.Text.RegularExpressions;

namespace Unspoken.Core;

public static partial class SecretName
{
    public const int MinValueLength = 4;

    public static string Validate(string name)
    {
        if (!NameRegex().IsMatch(name))
        {
            throw new UnspokenException(
                "Invalid secret name. Use 1-64 chars: letters, digits, '_', '.', '-' (must start with a letter or digit).",
                ExitCode.Usage);
        }

        return name;
    }

    public static bool IsValidEnvVar(string name) => EnvRegex().IsMatch(name);

    /// <summary>my-api.key -> MY_API_KEY</summary>
    public static string ToEnvVar(string secretName) =>
        secretName.ToUpperInvariant().Replace('-', '_').Replace('.', '_');

    /// <summary>"My Item/api key" -> "My-Item-api-key"; null if nothing usable is left or it's too long.</summary>
    public static string? FromExternal(string external)
    {
        var chars = external.Select(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-' ? c : '-').ToArray();
        var name = new string(chars).Trim('-', '.', '_');
        return name.Length is > 0 and <= 64 && NameRegex().IsMatch(name) ? name : null;
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
    private static partial Regex NameRegex();

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$")]
    private static partial Regex EnvRegex();
}

/// <summary>Downstream MCP server names: become tool prefixes ("github" -> "github__create_issue").</summary>
public static partial class DownstreamName
{
    public static string Validate(string name) =>
        NameRegex().IsMatch(name) && !name.Contains("--", StringComparison.Ordinal)
            ? name
            : throw new UnspokenException("Server names: 1-24 lowercase letters, digits and single dashes (e.g. github, my-db).", ExitCode.Usage);

    [GeneratedRegex("^[a-z0-9]([a-z0-9-]{0,22}[a-z0-9])?$")]
    private static partial Regex NameRegex();
}
