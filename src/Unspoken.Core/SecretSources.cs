namespace Unspoken.Core;

/// <summary>An external secret store. Implementations must never log or return values anywhere but the caller.</summary>
public interface ISecretSource
{
    string GetSecret(string name, string? version);

    IReadOnlyList<string> ListSecretNames();
}

/// <summary>Builds a source from its config. <paramref name="localSecret"/> reads local Unspoken secrets (e.g. a client secret).</summary>
public delegate ISecretSource SecretSourceFactory(SourceConfig config, Func<string, string> localSecret);

/// <summary>Resolves a secret's value: local values directly, linked ones from their external source.</summary>
public static class SecretResolver
{
    public static SecretSourceFactory DefaultFactory { get; } = (config, localSecret) => config.Kind switch
    {
        SourceConfig.AzureKeyVault => new AzureKeyVaultSource(config.VaultUrl, AzureTokenProviders.Create(config, localSecret)),
        _ => throw new UnspokenException($"Unsupported source kind '{config.Kind}'."),
    };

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
        (factory ?? DefaultFactory)(config, vault.GetValueForInjection);
}
