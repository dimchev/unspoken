using System.Text.Json;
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
    public Dictionary<string, TeamLink> Teams { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public TeamIdentity? TeamIdentity { get; set; }
    public List<DynamicLease> Leases { get; set; } = [];

    /// <summary>P-256 key pair for the encrypted audit log (PKCS#8 private, SPKI public).</summary>
    public byte[]? AuditPrivateKey { get; set; }

    public byte[]? AuditPublicKey { get; set; }

    /// <summary>
    /// "command": an approval covers only the exact command (program, arguments, folder) or HTTP request; "secret": any use.
    /// In the vault, not config.json, because widening it is a loosening an agent mustn't do with a file write.
    /// </summary>
    public string ApprovalScope { get; set; } = Core.ApprovalScope.Command;

    /// <summary>Where children holding secrets may connect: proxy (bound hosts only), offline, none. In the vault for the same reason.</summary>
    public string Sandbox { get; set; } = "proxy";

    /// <summary>Unspoken Hubs this device signed in to, by base URL.</summary>
    public Dictionary<string, HubLogin> Hubs { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>How this device signs in to an Unspoken Hub. The credential itself is a sensitive local secret.</summary>
public sealed class HubLogin
{
    /// <summary>The organization's agent-policy baseline, as last fetched from this Hub.</summary>
    public OrgPolicy? Policy { get; set; }

    public const string Device = "device";
    public const string Oidc = "oidc";

    public string Url { get; set; } = "";

    /// <summary>"device" (a device token from the Hub admin) or "oidc" (single sign-on; the credential is a refresh token).</summary>
    public string Auth { get; set; } = Device;

    public string CredentialRef { get; set; } = "";
    public string? Authority { get; set; }
    public string? ClientId { get; set; }
    public string? Scope { get; set; }
}

/// <summary>
/// A secret minted per use (temporary DB login, STS session, access token) instead of stored. Inside the encrypted vault:
/// it decides which admin credential mints what, so changing it needs human proof.
/// </summary>
public sealed class DynamicConfig
{
    public const string Postgres = "postgres";
    public const string SqlServer = "sqlserver";
    public const string AzureToken = "azure-token";
    public const string AwsSts = "aws-sts";
    public const string HashiCorp = "hashicorp-dynamic";

    public string Kind { get; set; } = "";
    public int TtlMinutes { get; set; } = 15;

    /// <summary>Kind-specific, non-secret settings (host, database, admin-user, resource, role-arn, path, ...).</summary>
    public Dictionary<string, string> Settings { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Database roles (or similar) the temporary identity gets.</summary>
    public List<string> Grants { get; set; } = [];

    /// <summary>Extra env vars filled from fields of the minted credential (ENV_VAR -> field), e.g. PGUSER -> username.</summary>
    public Dictionary<string, string> Env { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Local Unspoken secret with the minting credential (admin password, client secret, secret access key).</summary>
    public string? CredentialRef { get; set; }

    public string Setting(string key) =>
        Settings.TryGetValue(key, out var v) ? v : throw new UnspokenException($"Dynamic secret ({Kind}) is missing setting '{key}'.", ExitCode.Usage);

    public string? OptionalSetting(string key) => Settings.TryGetValue(key, out var v) ? v : null;
}

/// <summary>A minted credential that must be revoked (dropped login, Vault lease). Kept until revoked, so a crash can't leak it.</summary>
public sealed class DynamicLease
{
    public string Id { get; set; } = "";
    public string Secret { get; set; } = "";
    public string Handle { get; set; } = "";
    public DateTimeOffset Created { get; set; }
    public DateTimeOffset Expires { get; set; }

    /// <summary>Snapshot, so the lease can be revoked even after the secret was changed or removed.</summary>
    public DynamicConfig Config { get; set; } = new();
}

/// <summary>An external secret store (e.g. an Azure Key Vault). Secrets can be linked to it instead of stored locally.</summary>
public sealed class SourceConfig
{
    public const string AzureKeyVault = "azure-keyvault";
    public const string Team = "team";
    public const string HashiCorpVault = "hashicorp-vault";
    public const string AwsSecretsManager = "aws-secrets-manager";
    public const string GcpSecretManager = "gcp-secret-manager";
    public const string OnePassword = "1password";
    public const string Bitwarden = "bitwarden";
    public const string WindowsCredentials = "windows-credentials";

    public string Kind { get; set; } = AzureKeyVault;

    /// <summary>Azure vault URL, HashiCorp Vault address, Bitwarden server URL, 1Password Connect host, or the team folder.</summary>
    public string VaultUrl { get; set; } = "";

    /// <summary>How Unspoken signs in; the values depend on <see cref="Kind"/>.</summary>
    public string Auth { get; set; } = "azure-cli";

    public string? TenantId { get; set; }

    /// <summary>Azure client id, HashiCorp AppRole role id, or AWS access key id.</summary>
    public string? ClientId { get; set; }

    /// <summary>Local Unspoken secret holding the source's credential (client secret, token, secret key, key file).</summary>
    public string? ClientSecretRef { get; set; }

    /// <summary>For kind "team": the local team name (see <see cref="TeamLink"/>).</summary>
    public string? TeamName { get; set; }

    /// <summary>HashiCorp: KV mount (default "secret"), KV version and enterprise namespace.</summary>
    public string? Mount { get; set; }

    public int? KvVersion { get; set; }
    public string? Namespace { get; set; }

    /// <summary>AWS region, and the AWS CLI profile for aws-cli auth.</summary>
    public string? Region { get; set; }

    public string? Profile { get; set; }

    /// <summary>GCP project id, or Bitwarden project id.</summary>
    public string? Project { get; set; }

    /// <summary>1Password vault used when a reference doesn't name one.</summary>
    public string? OpVault { get; set; }

    /// <summary>Windows Credential Manager target filter (e.g. "git:*").</summary>
    public string? Filter { get; set; }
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

    /// <summary>The HTTP broker may put this secret in the URL or body, not only in headers (human opt-in).</summary>
    public bool AllowInBody { get; set; }

    /// <summary>For dynamic secrets: how to mint a value per use. Value is then empty.</summary>
    public DynamicConfig? Dynamic { get; set; }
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

    /// <summary>If set, an agent using this policy must run under a matching program (else it's treated as spoofed).</summary>
    public AgentAttestation? Attest { get; set; }
}

/// <summary>
/// Which program must be among the caller's ancestor processes, e.g. a signed VS Code for "copilot". It proves the call
/// comes from inside that program (any extension or terminal in it), not from which extension.
/// </summary>
public sealed class AgentAttestation
{
    /// <summary>Executable file names ("Code.exe") or, with a '/', path fragments ("/Visual Studio Code.app/").</summary>
    public List<string> Executables { get; set; } = [];

    /// <summary>Windows: required Authenticode publisher (certificate subject O= / CN=), e.g. "Microsoft Corporation".</summary>
    public string? Publisher { get; set; }
}

public sealed record AttestationResult(bool Verified, string Evidence);

/// <summary>
/// An organization's agent-policy baseline, published by its admins on the Hub. It can only tighten what a device's own
/// policies allow (more denials, more approvals, no secret creation, required attestation), so a tampered Hub can block
/// agents but never give them more.
/// </summary>
public sealed class OrgPolicy
{
    public int Version { get; set; }
    public DateTimeOffset Fetched { get; set; }

    /// <summary>By agent name; "*" applies to every agent.</summary>
    public Dictionary<string, OrgAgentPolicy> Agents { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public static OrgPolicy? Parse(Stream json)
    {
        try
        {
            return JsonSerializer.Deserialize(json, UnspokenJson.Default.OrgPolicy) is { } p
                ? new OrgPolicy { Version = p.Version, Fetched = DateTimeOffset.UtcNow, Agents = new(p.Agents, StringComparer.OrdinalIgnoreCase) }
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed class OrgAgentPolicy
{
    public List<string> Deny { get; set; } = [];
    public List<string> Approve { get; set; } = [];
    public List<string> ToolDeny { get; set; } = [];
    public List<string> ToolApprove { get; set; } = [];

    /// <summary>False: agents may not create secrets, whatever local policies say.</summary>
    public bool CanCreate { get; set; } = true;

    public AgentAttestation? Attest { get; set; }
}

/// <summary>Checks the calling process tree against a rule (platform-specific; supplied by the app).</summary>
public interface IAgentAttestor
{
    AttestationResult Check(AgentAttestation rule);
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

    /// <summary>Remote server (MCP Streamable HTTP): its https URL, set instead of <see cref="Command"/>.</summary>
    public string? Url { get; set; }

    /// <summary>"sse" for servers still on the legacy HTTP+SSE transport (2024-11-05); null = Streamable HTTP.</summary>
    public string? Transport { get; set; }

    /// <summary>HTTP headers sent to a remote server; values may contain {{secret:NAME}}.</summary>
    public Dictionary<string, string> Headers { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Remote server signed in to with OAuth (<c>gateway login</c>); its access token is sent as a bearer header.</summary>
    public DownstreamOAuth? OAuth { get; set; }

    public bool IsRemote => Url is not null;
}

public sealed class AccessGrant
{
    public string Agent { get; set; } = "";
    public string Secret { get; set; } = "";
    public DateTimeOffset Expires { get; set; }

    /// <summary>Hash of the exact command/request it was approved for; null = any use of the secret.</summary>
    public string? Scope { get; set; }
}

public sealed class AccessRequest
{
    public string Id { get; set; } = "";
    public string Agent { get; set; } = "";
    public List<string> Secrets { get; set; } = [];
    public string? Command { get; set; }
    public DateTimeOffset Created { get; set; }

    /// <summary>Hash of the exact command/request (see <see cref="ApprovalScope"/>); approving binds the grant to it.</summary>
    public string? Scope { get; set; }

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

/// <summary>What an approval covers, and the hash that binds a grant to one exact command or request.</summary>
public static class ApprovalScope
{
    public const string Command = "command";
    public const string Secret = "secret";

    public static string ForRun(string program, IEnumerable<string> args, string cwd) =>
        Hash("run", [program, .. args, Path.GetFullPath(cwd)]);

    /// <summary>
    /// Binds an HTTP approval to the method, URL template and, when given, the header and body templates
    /// (placeholders unresolved), so an approved request can't be replayed with a different body.
    /// </summary>
    public static string ForHttp(string method, string urlTemplate, string? content = null) =>
        content is null
            ? Hash("http", [method.ToUpperInvariant(), urlTemplate])
            : Hash("http", [method.ToUpperInvariant(), urlTemplate, content]);

    /// <summary>The longest command text shown for approval. Anything longer can't be approved: nobody can review it.</summary>
    public const int MaxDisplay = 4000;

    /// <summary>Ends a command text that was cut at <see cref="MaxDisplay"/>.</summary>
    public const string TooLongMarker = " \u2026[too long to show in full]";

    /// <summary>"psql -c 'select 1'  (in /work)" style text for the approval prompt (arguments are never secret: values travel in env).</summary>
    public static string Display(string program, IEnumerable<string> args, string? cwd = null)
    {
        var text = string.Join(' ', new[] { program }.Concat(args).Select(a => a.Length == 0 || a.Any(char.IsWhiteSpace) ? $"\"{a}\"" : a));
        if (cwd is not null)
        {
            text += $"   (in {Path.GetFullPath(cwd)})";
        }

        return Clean(text);
    }

    /// <summary>Control characters (escape sequences, line breaks) become spaces; long text is cut and marked unreviewable.</summary>
    public static string Clean(string text)
    {
        text = new string(text.Select(c => char.IsControl(c) || c is '\u200b' or '\u200e' or '\u200f' or '\u202e' or '\u2066' or '\u2067' or '\u2068' or '\u2069' ? ' ' : c).ToArray());
        return text.Length > MaxDisplay ? text[..MaxDisplay] + TooLongMarker : text;
    }

    /// <summary>True when the human can't see the whole command, so it must not be approved.</summary>
    public static bool IsTooLongToReview(string? display) =>
        display is not null && display.EndsWith(TooLongMarker, StringComparison.Ordinal);

    private static string Hash(string kind, IEnumerable<string> parts)
    {
        var sb = new System.Text.StringBuilder(kind);
        foreach (var part in parts)
        {
            sb.Append('\0').Append(part.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(':').Append(part);
        }

        return kind + ":" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sb.ToString())))[..32];
    }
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

    /// <summary>Secret, detail and agent, encrypted to the vault's audit key (readable only when unlocked).</summary>
    public string? Enc { get; set; }
}

internal sealed class AuditPrivatePart
{
    public string? Secret { get; set; }
    public string? Detail { get; set; }
    public string? Agent { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(UnspokenConfig))]
[JsonSerializable(typeof(List<SecretInfo>))]
[JsonSerializable(typeof(StatusInfo))]
[JsonSerializable(typeof(List<AuditEntry>))]
[JsonSerializable(typeof(List<TeamInfo>))]
[JsonSerializable(typeof(List<TeamSecretInfo>))]
[JsonSerializable(typeof(OrgPolicy))]
public partial class UnspokenJson : JsonSerializerContext;

[JsonSourceGenerationOptions(WriteIndented = false, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(VaultFileModel))]
[JsonSerializable(typeof(VaultPayload))]
[JsonSerializable(typeof(AuditEntry))]
[JsonSerializable(typeof(AuditPrivatePart))]
internal partial class UnspokenCompactJson : JsonSerializerContext;
