namespace Unspoken.Core;

/// <summary>An external secret store. Implementations must never log or return values anywhere but the caller.</summary>
public interface ISecretSource
{
    string GetSecret(string name, string? version);

    IReadOnlyList<string> ListSecretNames();
}

/// <summary>Builds a source from its config. <paramref name="localSecret"/> reads local Unspoken secrets (e.g. a client secret).</summary>
public delegate ISecretSource SecretSourceFactory(SourceConfig config, Func<string, string> localSecret);

/// <summary>
/// A freshly minted credential. <see cref="Env"/> holds non-secret companions (user name, host); <see cref="SecretEnv"/>
/// secret ones (session token) that are masked like the value.
/// </summary>
public sealed record MintedSecret(string Value, IReadOnlyDictionary<string, string> Env, DateTimeOffset Expires, string? Handle,
    IReadOnlyDictionary<string, string>? SecretEnv = null);

/// <summary>Mints short-lived credentials. Implementations must never log or return the minting credential.</summary>
public interface ISecretMinter
{
    MintedSecret Mint(TimeSpan ttl);

    /// <summary>Revokes a minted credential by its handle. Must succeed if it's already gone.</summary>
    void Revoke(string handle);
}

/// <param name="localSecret">Reads local Unspoken secrets (the minting credential).</param>
/// <param name="source">Looks up a configured source (e.g. the HashiCorp Vault a dynamic secret comes from).</param>
public delegate ISecretMinter SecretMinterFactory(DynamicConfig config, Func<string, string> localSecret, Func<string, SourceConfig?> source);

/// <summary>Resolves a secret's value: local values directly, linked ones from their external source.</summary>
public static class SecretResolver
{
    /// <summary>Core alone knows no external sources; the app plugs them in (Unspoken.Sources).</summary>
    public static SecretSourceFactory NoExternalSources { get; } = (config, _) =>
        throw new UnspokenException($"Source kind '{config.Kind}' is not available in this build.");

    public static SecretMinterFactory NoMinters { get; } = (config, _, _) =>
        throw new UnspokenException($"Dynamic secret kind '{config.Kind}' is not available in this build.");

    public static string Resolve(SecretVault vault, string name, SecretSourceFactory? factory = null)
    {
        if (vault.GetLink(name) is not { } link)
        {
            return vault.GetValueForInjection(name);
        }

        var config = vault.Sources.TryGetValue(link.Source, out var c)
            ? c
            : throw new UnspokenException($"Secret '{name}' points to unknown source '{link.Source}'.", ExitCode.NotFound);
        var value = CreateSource(vault, config, factory).GetSecret(link.ExternalName, link.Version);
        if (value.Length < SecretName.MinValueLength)
        {
            throw new UnspokenException(
                $"'{name}' in {link.Source} is shorter than {SecretName.MinValueLength} characters and can't be redacted reliably; refusing to inject it.");
        }

        return value;
    }

    public static ISecretSource CreateSource(SecretVault vault, SourceConfig config, SecretSourceFactory? factory = null) =>
        config.Kind == SourceConfig.Team
            ? TeamVault.OpenSource(vault, config.TeamName ?? "")
            : (factory ?? NoExternalSources)(config, vault.GetValueForInjection);
}
