using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>Builds every supported external source from its config. Network code lives here, not in Core.</summary>
public static class ExternalSources
{
    public static SecretSourceFactory Factory { get; } = (config, localSecret) => config.Kind switch
    {
        SourceConfig.AzureKeyVault => new AzureKeyVaultSource(config.VaultUrl, AzureTokenProviders.Create(config, localSecret)),
        SourceConfig.HashiCorpVault => new HashiCorpVaultSource(config.VaultUrl, config.Mount, config.KvVersion, config.Namespace,
            HashiCorpVaultSource.CreateTokens(config, localSecret)),
        SourceConfig.AwsSecretsManager => new AwsSecretsManagerSource(config.Region ?? "", AwsSecretsManagerSource.CreateCredentials(config, localSecret)),
        SourceConfig.GcpSecretManager => new GcpSecretManagerSource(config.Project ?? "", GcpSecretManagerSource.CreateTokens(config, localSecret)),
        SourceConfig.OnePassword => OnePasswordSource.Create(config, localSecret),
        SourceConfig.Bitwarden => BitwardenSource.Create(config, localSecret),
        SourceConfig.WindowsCredentials => new WindowsCredentialSource(config.Filter),
        _ => throw new UnspokenException($"Unsupported source kind '{config.Kind}'."),
    };
}
