using System.Text.Json.Serialization;

namespace Unspoken.Core;

internal sealed class SealedModel
{
    public byte[] Nonce { get; set; } = [];
    public byte[] Ciphertext { get; set; } = [];
    public byte[] Tag { get; set; } = [];

    public static SealedModel From(Sealed s) => new() { Nonce = s.Nonce, Ciphertext = s.Ciphertext, Tag = s.Tag };

    public Sealed ToSealed() => new(Nonce, Ciphertext, Tag);
}

/// <summary>On-disk vault. Only KDF parameters are plaintext; secret names, values and metadata are encrypted.</summary>
internal sealed class VaultFileModel
{
    public int Format { get; set; } = 1;
    public string Kdf { get; set; } = "PBKDF2-SHA256";
    public int Iterations { get; set; }
    public byte[] Salt { get; set; } = [];
    public SealedModel WrappedKey { get; set; } = new();
    public SealedModel Payload { get; set; } = new();
}

internal sealed class VaultPayload
{
    public Dictionary<string, SecretEntry> Secrets { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, AgentPolicy> Policies { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AccessGrant> Grants { get; set; } = [];
    public List<AccessRequest> Requests { get; set; } = [];
    public HumanProofSettings HumanProof { get; set; } = new();
    public Dictionary<string, SourceConfig> Sources { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, DownstreamServer> Downstreams { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>An external secret store (e.g. an Azure Key Vault). Secrets can be linked to it instead of stored locally.</summary>
public sealed class SourceConfig
{
    public const string AzureKeyVault = "azure-keyvault";

    public string Kind { get; set; } = AzureKeyVault;
    public string VaultUrl { get; set; } = "";

    /// <summary>azure-cli | managed-identity | service-principal</summary>
    public string Auth { get; set; } = "azure-cli";

    public string? TenantId { get; set; }
    public string? ClientId { get; set; }

    /// <summary>Name of the local Unspoken secret that holds the service principal's client secret.</summary>
    public string? ClientSecretRef { get; set; }
}

/// <summary>
/// How a human proves presence for security-loosening actions. Lives inside the encrypted vault so an agent
/// can't swap in its own key. The master password is always accepted as a fallback.
/// </summary>
public sealed class HumanProofSettings
{
    public const string Password = "password";
    public const string Fido2 = "fido2";

    public string Method { get; set; } = Password;
    public byte[]? CredentialId { get; set; }

    /// <summary>SubjectPublicKeyInfo (DER) of the enrolled WebAuthn credential.</summary>
    public byte[]? PublicKey { get; set; }

    /// <summary>ES256 or RS256.</summary>
    public string? Algorithm { get; set; }

    /// <summary>"windows" (webauthn.dll) or "linux" (libfido2 tools).</summary>
    public string? Platform { get; set; }

    public DateTimeOffset? Enrolled { get; set; }
}

internal sealed class SecretEntry
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
    public List<string> Tags { get; set; } = [];
    public string? Description { get; set; }
    public bool Generated { get; set; }
    public bool Sensitive { get; set; }
    public DateTimeOffset Created { get; set; }
    public DateTimeOffset Updated { get; set; }

    /// <summary>For linked secrets: the source name; Value is then empty and fetched at use time.</summary>
    public string? Source { get; set; }

    public string? ExternalName { get; set; }
    public string? ExternalVersion { get; set; }

    /// <summary>Hosts this secret may be sent to by the HTTP broker ("api.example.com", "*.example.com", "host:8443").</summary>
    public List<string> AllowedHosts { get; set; } = [];
}

/// <summary>Safe-to-display metadata. Deliberately has no value field.</summary>
public sealed record SecretInfo(
    string Name,
    IReadOnlyList<string> Tags,
    string? Description,
    bool Generated,
    bool Sensitive,
    DateTimeOffset Created,
    DateTimeOffset Updated,
    string? LinkedTo = null,
    IReadOnlyList<string>? AllowedHosts = null);

/// <summary>
/// What an agent may do. Patterns are name globs ("OPENAI_*") or "tag:&lt;tag&gt;".
/// Stored inside the encrypted vault; changing it requires the master password.
/// </summary>
public sealed class AgentPolicy
{
    public List<string> Allow { get; set; } = ["*"];
    public List<string> Deny { get; set; } = [];
    public List<string> Approve { get; set; } = [];
    public bool CanCreate { get; set; } = true;

    /// <summary>MCP gateway tools, as "server.tool" globs (e.g. "github.list_*").</summary>
    public List<string> ToolAllow { get; set; } = ["*"];

    public List<string> ToolDeny { get; set; } = [];
    public List<string> ToolApprove { get; set; } = [];
}

/// <summary>
/// An MCP server that the gateway starts and fronts. Stored inside the encrypted vault: it decides which program
/// receives which secret, so changing it needs human proof.
/// </summary>
public sealed class DownstreamServer
{
    public string Command { get; set; } = "";

    /// <summary>Arguments; may contain {{secret:NAME}} (filled in at launch; visible in the process list while running).</summary>
    public List<string> Args { get; set; } = [];

    /// <summary>Plain (non-secret) environment variables.</summary>
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);

    /// <summary>ENV_VAR -> secret name, injected from the vault at launch.</summary>
    public Dictionary<string, string> SecretEnv { get; set; } = new(StringComparer.Ordinal);

    public string? Cwd { get; set; }
    public bool Enabled { get; set; } = true;
}

public sealed class AccessGrant
{
    public string Agent { get; set; } = "";
    public string Secret { get; set; } = "";
    public DateTimeOffset Expires { get; set; }
}

public sealed class AccessRequest
{
    public string Id { get; set; } = "";
    public string Agent { get; set; } = "";
    public List<string> Secrets { get; set; } = [];
    public string? Command { get; set; }
    public DateTimeOffset Created { get; set; }

    /// <summary>When an approval pop-up was last shown for this request (avoids stacking windows on retries).</summary>
    public DateTimeOffset? Prompted { get; set; }
}

public enum AccessDecision
{
    Allowed,
    Denied,
    NeedsApproval,
}

public sealed record AccessResult(AccessDecision Decision, string? Reason, IReadOnlyList<string> NeedsApprovalFor);

public sealed class UnspokenConfig
{
    public int SessionMinutes { get; set; } = 480;

    /// <summary>Open an approval window when an agent needs approval, and let the agent's call wait for it.</summary>
    public bool ApprovalPopup { get; set; } = true;

    public int ApprovalWaitSeconds { get; set; } = 90;

    /// <summary>Default length of an approval grant.</summary>
    public int ApprovalMinutes { get; set; } = 15;
}

public sealed record StatusInfo(
    string Product,
    string Version,
    bool Initialized,
    bool Unlocked,
    DateTimeOffset? UnlockedUntil,
    int? SecretCount,
    string DataDir,
    string SessionProtection);

public sealed class AuditEntry
{
    public string Ts { get; set; } = "";
    public string Action { get; set; } = "";
    public string? Secret { get; set; }
    public bool Ok { get; set; }
    public string? Detail { get; set; }
    public string User { get; set; } = "";
    public string? Agent { get; set; }
    public int Pid { get; set; }
    public string Prev { get; set; } = "";
    public string Hash { get; set; } = "";
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(UnspokenConfig))]
[JsonSerializable(typeof(List<SecretInfo>))]
[JsonSerializable(typeof(StatusInfo))]
[JsonSerializable(typeof(List<AuditEntry>))]
public partial class UnspokenJson : JsonSerializerContext;

[JsonSourceGenerationOptions(WriteIndented = false, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(VaultFileModel))]
[JsonSerializable(typeof(VaultPayload))]
[JsonSerializable(typeof(AuditEntry))]
internal partial class UnspokenCompactJson : JsonSerializerContext;
