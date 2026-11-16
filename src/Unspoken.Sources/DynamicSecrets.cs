using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Unspoken.Core;

namespace Unspoken.Sources;

/// <summary>Runs a CLI with SQL (or other input) on stdin, so generated passwords never appear in arguments.</summary>
public delegate ToolRunner.Result CliStdinRunner(string tool, IReadOnlyList<string> args, IReadOnlyDictionary<string, string> env, string stdin);

/// <summary>Builds every supported minter for dynamic secrets.</summary>
public static class DynamicMinters
{
    public static CliStdinRunner DefaultRunner { get; } =
        (tool, args, env, stdin) => ToolRunner.Run(tool, args, stdin, TimeSpan.FromSeconds(60), env: env);

    public static SecretMinterFactory Factory { get; } = (config, localSecret, source) => config.Kind switch
    {
        DynamicConfig.Postgres => new PostgresMinter(config, localSecret),
        DynamicConfig.SqlServer => new SqlServerMinter(config, localSecret),
        DynamicConfig.AzureToken => new AzureTokenMinter(config, localSecret),
        DynamicConfig.AwsSts => new AwsStsMinter(config, localSecret),
        DynamicConfig.HashiCorp => new HashiCorpDynamicMinter(config, localSecret, source),
        _ => throw new UnspokenException($"Unsupported dynamic secret kind '{config.Kind}'."),
    };

    internal static string NewLoginName() => "unspoken_" + RandomNumberGenerator.GetString("abcdefghijklmnopqrstuvwxyz0123456789", 10);

    internal static bool IsOurLogin(string name) => Regex.IsMatch(name, "^unspoken_[a-z0-9]{10}$");

    internal static string Credential(DynamicConfig config, Func<string, string> localSecret, string what) =>
        localSecret(config.CredentialRef ?? throw new UnspokenException($"This dynamic secret needs {what} (--admin-password-from / --secret-key-from).",
            ExitCode.Usage));

    /// <summary>CLI failure text, with every value that could have been echoed back (e.g. "LINE 1: CREATE ROLE ... PASSWORD") masked.</summary>
    internal static UnspokenException Failure(string tool, ToolRunner.Result result, params string[] hide)
    {
        var redactions = hide.Where(h => h.Length >= SecretName.MinValueLength).Select(h => new KeyValuePair<string, string>("hidden", h)).ToList();
        var text = StreamRedactor.Redact(result.StdErr.Length > 0 ? result.StdErr : result.StdOut, redactions);
        return new UnspokenException($"{tool} failed: {SourceSupport.Brief(text)}");
    }
}

/// <summary>
/// PostgreSQL: a temporary LOGIN role per use, member of the configured roles, with VALID UNTIL as a server-side backstop.
/// Runs 'psql' with the admin password in PGPASSWORD and the SQL on stdin.
/// </summary>
public sealed partial class PostgresMinter(DynamicConfig config, Func<string, string> localSecret, CliStdinRunner? runner = null,
    TimeProvider? time = null) : ISecretMinter
{
    public MintedSecret Mint(TimeSpan ttl)
    {
        foreach (var grant in config.Grants)
        {
            ValidateRole(grant);
        }

        var user = DynamicMinters.NewLoginName();
        var password = SecretGenerator.Generate(32, "alnum");
        var until = (time ?? TimeProvider.System).GetUtcNow() + ttl;
        var sql = $"CREATE ROLE {Ident(user)} LOGIN PASSWORD '{password}' VALID UNTIL '{until.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)}+00' " +
                  $"CONNECTION LIMIT 10{(config.Grants.Count > 0 ? " IN ROLE " + string.Join(", ", config.Grants.Select(Ident)) : "")};\n";
        Run(sql, password);

        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["PGHOST"] = config.Setting("host"),
            ["PGPORT"] = config.OptionalSetting("port") ?? "5432",
            ["PGDATABASE"] = config.Setting("database"),
            ["PGUSER"] = user,
        };
        if (config.OptionalSetting("sslmode") is { } sslmode)
        {
            env["PGSSLMODE"] = sslmode;
        }

        return new MintedSecret(password, env, until, user);
    }

    public void Revoke(string handle)
    {
        if (!DynamicMinters.IsOurLogin(handle))
        {
            throw new UnspokenException($"Refusing to drop '{handle}': not a role Unspoken created.", ExitCode.Denied);
        }

        // Ends open sessions, hands anything it created to the admin, then drops the role. No-op if it's already gone.
        Run($$"""
            DO $$
            BEGIN
              IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{{handle}}') THEN
                PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{handle}}';
                EXECUTE 'REASSIGN OWNED BY {{Ident(handle)}} TO ' || quote_ident(current_user);
                EXECUTE 'DROP OWNED BY {{Ident(handle)}}';
                EXECUTE 'DROP ROLE {{Ident(handle)}}';
              END IF;
            END $$;

            """, null);
    }

    private void Run(string sql, string? hide)
    {
        var admin = DynamicMinters.Credential(config, localSecret, "an admin password");
        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["PGHOST"] = config.Setting("host"),
            ["PGPORT"] = config.OptionalSetting("port") ?? "5432",
            ["PGDATABASE"] = config.Setting("database"),
            ["PGUSER"] = config.Setting("admin-user"),
            ["PGPASSWORD"] = admin,
            ["PGCONNECT_TIMEOUT"] = "15",
            ["PGAPPNAME"] = "unspoken",
        };
        if (config.OptionalSetting("sslmode") is { } sslmode)
        {
            env["PGSSLMODE"] = sslmode;
        }

        var result = (runner ?? DynamicMinters.DefaultRunner)("psql", ["-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-"], env, sql);
        if (result.ExitCode != 0)
        {
            throw DynamicMinters.Failure("psql", result, admin, hide ?? "");
        }
    }

    public static string ValidateRole(string role) =>
        RoleRegex().IsMatch(role) ? role : throw new UnspokenException($"Invalid PostgreSQL role name '{role}'.", ExitCode.Usage);

    private static string Ident(string name) => "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_$]{0,62}$")]
    private static partial Regex RoleRegex();
}

/// <summary>
/// SQL Server / Azure SQL: a temporary login + database user (or a contained database user) per use, added to the
/// configured database roles. Runs 'sqlcmd' with the admin password in SQLCMDPASSWORD and the SQL on stdin.
/// </summary>
public sealed partial class SqlServerMinter(DynamicConfig config, Func<string, string> localSecret, CliStdinRunner? runner = null,
    TimeProvider? time = null) : ISecretMinter
{
    private bool Contained => config.OptionalSetting("contained") == "true";

    public MintedSecret Mint(TimeSpan ttl)
    {
        foreach (var grant in config.Grants)
        {
            ValidateRole(grant);
        }

        var user = DynamicMinters.NewLoginName();
        var password = SecretGenerator.Generate(28, "alnum") + "Aa1-"; // meets the default complexity policy
        var roles = string.Concat(config.Grants.Select(r => $"ALTER ROLE {Ident(r)} ADD MEMBER {Ident(user)};\n"));
        if (Contained)
        {
            Run(config.Setting("database"), $"CREATE USER {Ident(user)} WITH PASSWORD = N'{password}';\n{roles}GO\n", password);
        }
        else
        {
            Run("master", $"CREATE LOGIN {Ident(user)} WITH PASSWORD = N'{password}', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;\nGO\n", password);
            try
            {
                Run(config.Setting("database"), $"CREATE USER {Ident(user)} FOR LOGIN {Ident(user)};\n{roles}GO\n", password);
            }
            catch (UnspokenException)
            {
                Revoke(user);
                throw;
            }
        }

        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SQLCMDSERVER"] = config.Setting("server"),
            ["SQLCMDDBNAME"] = config.Setting("database"),
            ["SQLCMDUSER"] = user,
        };
        return new MintedSecret(password, env, (time ?? TimeProvider.System).GetUtcNow() + ttl, user);
    }

    public void Revoke(string handle)
    {
        if (!DynamicMinters.IsOurLogin(handle))
        {
            throw new UnspokenException($"Refusing to drop '{handle}': not a login Unspoken created.", ExitCode.Denied);
        }

        var kill = $"""
            DECLARE @k nvarchar(max) = N'';
            SELECT @k = @k + N'KILL ' + CAST(session_id AS nvarchar(10)) + N';' FROM sys.dm_exec_sessions WHERE original_login_name = N'{handle}';
            BEGIN TRY EXEC (@k); END TRY BEGIN CATCH END CATCH;

            """;
        var dropUser = $"IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{handle}') DROP USER {Ident(handle)};\n";
        if (Contained)
        {
            Run(config.Setting("database"), kill + dropUser + "GO\n", null);
            return;
        }

        Run("master", kill + "GO\n", null);
        Run(config.Setting("database"), dropUser + "GO\n", null);
        Run("master", $"IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'{handle}') DROP LOGIN {Ident(handle)};\nGO\n", null);
    }

    private void Run(string database, string sql, string? hide)
    {
        var admin = DynamicMinters.Credential(config, localSecret, "an admin password");
        var args = new List<string> { "-S", config.Setting("server"), "-d", database, "-U", config.Setting("admin-user"), "-b", "-I" };
        if (config.OptionalSetting("trust-server-certificate") == "true")
        {
            args.Add("-C");
        }

        var env = new Dictionary<string, string>(StringComparer.Ordinal) { ["SQLCMDPASSWORD"] = admin };
        var result = (runner ?? DynamicMinters.DefaultRunner)("sqlcmd", args, env, sql);
        if (result.ExitCode != 0)
        {
            throw DynamicMinters.Failure("sqlcmd", result, admin, hide ?? "");
        }
    }

    public static string ValidateRole(string role) =>
        RoleRegex().IsMatch(role) ? role : throw new UnspokenException($"Invalid SQL Server role name '{role}'.", ExitCode.Usage);

    private static string Ident(string name) => "[" + name.Replace("]", "]]", StringComparison.Ordinal) + "]";

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]{0,127}$")]
    private static partial Regex RoleRegex();
}

/// <summary>
/// A Microsoft Entra access token for one resource (ARM, Storage, SQL, Key Vault, Graph...), minted per use. Entra decides
/// the lifetime (typically 60-90 minutes); it can't be revoked early, but it never outlives that.
/// </summary>
public sealed class AzureTokenMinter(DynamicConfig config, Func<string, string> localSecret, HttpClient? http = null) : ISecretMinter
{
    public MintedSecret Mint(TimeSpan ttl)
    {
        var resource = NormalizeResource(config.Setting("resource"));
        CachedTokenProvider provider = config.OptionalSetting("auth") switch
        {
            AzureTokenProviders.ServicePrincipal => new ServicePrincipalTokenProvider(resource, config.Setting("tenant"), config.Setting("client-id"),
                () => DynamicMinters.Credential(config, localSecret, "a client secret"), http),
            AzureTokenProviders.AzureCli => new AzureCliTokenProvider(resource, config.OptionalSetting("tenant")),
            null or AzureTokenProviders.ManagedIdentity => new ManagedIdentityTokenProvider(resource, config.OptionalSetting("client-id"), http),
            var other => throw new UnspokenException($"Unknown auth '{other}' for an Azure token.", ExitCode.Usage),
        };

        var token = provider.GetToken();
        return new MintedSecret(token, new Dictionary<string, string>(), provider.Expires, Handle: null);
    }

    public void Revoke(string handle)
    {
        // Entra access tokens can't be revoked; they expire on their own.
    }

    /// <summary>"https://management.azure.com/" -> "https://management.azure.com" (the scope becomes resource + "/.default").</summary>
    public static string NormalizeResource(string resource)
    {
        var trimmed = resource.Trim().TrimEnd('/');
        return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == "api")
            ? trimmed
            : throw new UnspokenException($"Invalid Azure resource '{resource}' (e.g. https://management.azure.com).", ExitCode.Usage);
    }
}

/// <summary>
/// AWS STS AssumeRole per use: a temporary key + session token (minimum 15 minutes). The value is the secret access key;
/// AWS_ACCESS_KEY_ID, AWS_SESSION_TOKEN and AWS_REGION come along as companions.
/// </summary>
public sealed partial class AwsStsMinter(DynamicConfig config, Func<string, string> localSecret, HttpClient? http = null,
    TimeProvider? time = null, CliRunner? cliRunner = null) : ISecretMinter
{
    public MintedSecret Mint(TimeSpan ttl)
    {
        var roleArn = ValidateRoleArn(config.Setting("role-arn"));
        var region = AwsSecretsManagerSource.ValidateRegion(config.OptionalSetting("region") ?? "us-east-1");
        var baseCredentials = AwsSecretsManagerSource.CreateCredentials(new SourceConfig
        {
            Auth = config.OptionalSetting("auth") ?? AwsSecretsManagerSource.AwsCliAuth,
            ClientId = config.OptionalSetting("access-key-id"),
            ClientSecretRef = config.CredentialRef,
            Profile = config.OptionalSetting("profile"),
        }, localSecret, cliRunner)();

        var seconds = (int)Math.Clamp(ttl.TotalSeconds, 900, 43200);
        var body = Encoding.UTF8.GetBytes(
            $"Action=AssumeRole&Version=2011-06-15&RoleArn={Uri.EscapeDataString(roleArn)}" +
            $"&RoleSessionName=unspoken-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}&DurationSeconds={seconds}");
        var host = $"sts.{region}.{(region.StartsWith("cn-", StringComparison.Ordinal) ? "amazonaws.com.cn" : "amazonaws.com")}";
        var now = (time ?? TimeProvider.System).GetUtcNow();
        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["content-type"] = "application/x-www-form-urlencoded; charset=utf-8",
            ["host"] = host,
            ["x-amz-date"] = now.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture),
        };
        if (baseCredentials.SessionToken is not null)
        {
            headers["x-amz-security-token"] = baseCredentials.SessionToken;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, $"https://{host}/") { Content = new ByteArrayContent(body) };
        request.Content.Headers.TryAddWithoutValidation("Content-Type", headers["content-type"]);
        foreach (var (key, value) in headers.Where(h => h.Key is not ("content-type" or "host")))
        {
            request.Headers.TryAddWithoutValidation(key, value);
        }

        request.Headers.TryAddWithoutValidation("Authorization",
            AwsSigV4.Authorization("POST", "/", "", headers, body, region, "sts", now, baseCredentials));

        XDocument doc;
        try
        {
            using var response = (http ?? SourceSupport.SharedHttp).Send(request);
            var xml = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            doc = XDocument.Parse(xml);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                var code = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Code")?.Value;
                throw new UnspokenException($"AWS STS refused AssumeRole ({code ?? ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}). " +
                                            "The base identity needs sts:AssumeRole on the role, and the role's trust policy must allow it.",
                    response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized || code is "AccessDenied" ? ExitCode.Denied : ExitCode.Error);
            }
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach {host}: {ex.Message}");
        }
        catch (System.Xml.XmlException)
        {
            throw new UnspokenException("AWS STS returned an unreadable response.");
        }

        string Field(string name) => doc.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value
                                     ?? throw new UnspokenException($"AWS STS response had no {name}.");
        var expires = DateTimeOffset.TryParse(Field("Expiration"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var e)
            ? e
            : now.AddSeconds(seconds);
        return new MintedSecret(Field("SecretAccessKey"),
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["AWS_ACCESS_KEY_ID"] = Field("AccessKeyId"), ["AWS_REGION"] = region, ["AWS_DEFAULT_REGION"] = region,
            },
            expires, Handle: null,
            new Dictionary<string, string>(StringComparer.Ordinal) { ["AWS_SESSION_TOKEN"] = Field("SessionToken") });
    }

    public void Revoke(string handle)
    {
        // STS sessions expire on their own (at least 15 minutes).
    }

    public static string ValidateRoleArn(string arn) =>
        RoleArnRegex().IsMatch(arn) ? arn : throw new UnspokenException($"Invalid IAM role ARN '{arn}'.", ExitCode.Usage);

    [GeneratedRegex(@"^arn:aws(-cn|-us-gov)?:iam::\d{12}:role/[\w+=,.@/-]{1,512}$")]
    private static partial Regex RoleArnRegex();
}

/// <summary>
/// HashiCorp Vault dynamic secrets engines (database, aws, rabbitmq...): reads a creds path, revokes the lease after use.
/// Uses an existing HashiCorp source for the address and authentication.
/// </summary>
public sealed partial class HashiCorpDynamicMinter(DynamicConfig config, Func<string, string> localSecret, Func<string, SourceConfig?> source,
    HttpClient? http = null, TimeProvider? time = null) : ISecretMinter
{
    private static readonly HashSet<string> SecretFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "secret_key", "security_token", "token", "private_key", "client_secret",
    };

    public MintedSecret Mint(TimeSpan ttl)
    {
        var (address, ns, tokens) = Connection();
        var path = ValidatePath(config.Setting("path"));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{address}/v1/{path}");
        AddHeaders(request, ns, tokens);
        using var doc = SourceSupport.SendJson(http ?? SourceSupport.SharedHttp, request, $"HashiCorp Vault {address}", path,
            "The token or AppRole needs 'read' on this creds path.");
        var root = doc.RootElement;
        var data = root.GetProperty("data");
        string FieldValue(string field) => data.TryGetProperty(field, out var v)
            ? v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText()
            : throw new UnspokenException($"'{path}' returned no field '{field}' (fields: {string.Join(", ", data.EnumerateObject().Select(p => p.Name))}).",
                ExitCode.NotFound);

        var value = FieldValue(config.OptionalSetting("value-field") ?? "password");
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        var secretEnv = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (envVar, field) in config.Env)
        {
            (SecretFields.Contains(field) ? secretEnv : env)[envVar] = FieldValue(field);
        }

        var lease = root.TryGetProperty("lease_id", out var l) ? l.GetString() : null;
        var leaseSeconds = root.TryGetProperty("lease_duration", out var d) && d.ValueKind == JsonValueKind.Number ? d.GetInt64() : 0;
        var now = (time ?? TimeProvider.System).GetUtcNow();
        var expires = leaseSeconds > 0 && TimeSpan.FromSeconds(leaseSeconds) < ttl ? now.AddSeconds(leaseSeconds) : now + ttl;
        return new MintedSecret(value, env, expires, string.IsNullOrEmpty(lease) ? null : lease, secretEnv);
    }

    public void Revoke(string handle)
    {
        var (address, ns, tokens) = Connection();
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("lease_id", handle);
            w.WriteEndObject();
        }

        using var request = new HttpRequestMessage(HttpMethod.Put, $"{address}/v1/sys/leases/revoke") { Content = new ByteArrayContent(buffer.ToArray()) };
        AddHeaders(request, ns, tokens);
        try
        {
            using var response = (http ?? SourceSupport.SharedHttp).Send(request);

            // 400 means Vault doesn't know the lease (already expired or revoked): nothing left to do.
            if (!response.IsSuccessStatusCode && response.StatusCode != HttpStatusCode.BadRequest)
            {
                throw new UnspokenException($"HashiCorp Vault couldn't revoke the lease (HTTP {(int)response.StatusCode}).",
                    response.StatusCode == HttpStatusCode.Forbidden ? ExitCode.Denied : ExitCode.Error);
            }
        }
        catch (HttpRequestException ex)
        {
            throw new UnspokenException($"Can't reach {address}: {ex.Message}");
        }
    }

    private (string Address, string? Ns, IAccessTokenProvider Tokens) Connection()
    {
        var name = config.Setting("source");
        var src = source(name) is { Kind: SourceConfig.HashiCorpVault } s
            ? s
            : throw new UnspokenException($"'{name}' is not a HashiCorp Vault source. Add it first: unspoken source add {name} --hashicorp-vault ...",
                ExitCode.NotFound);
        return (SourceSupport.NormalizeAddress(src.VaultUrl, "The Vault address"), src.Namespace,
            HashiCorpVaultSource.CreateTokens(src, localSecret, http));
    }

    private static void AddHeaders(HttpRequestMessage request, string? ns, IAccessTokenProvider tokens)
    {
        request.Headers.Add("X-Vault-Token", tokens.GetToken());
        request.Headers.Add("X-Vault-Request", "true");
        if (ns is not null)
        {
            request.Headers.Add("X-Vault-Namespace", ns);
        }
    }

    public static string ValidatePath(string path) =>
        PathRegex().IsMatch(path) && !path.Split('/').Any(s => s is "." or "..")
            ? path
            : throw new UnspokenException($"Invalid HashiCorp Vault path '{path}'.", ExitCode.Usage);

    [GeneratedRegex("^[A-Za-z0-9_.@-]+(/[A-Za-z0-9_.@-]+)+$")]
    private static partial Regex PathRegex();
}
