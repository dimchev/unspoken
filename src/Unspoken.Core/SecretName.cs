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

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
    private static partial Regex NameRegex();

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$")]
    private static partial Regex EnvRegex();
}
