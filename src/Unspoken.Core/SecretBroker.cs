using System.Security.Cryptography;
using System.Text;

namespace Unspoken.Core;

/// <summary>
/// Agent identity is a label (from MCP config '--agent', UNSPOKEN_AGENT, or the MCP client name).
/// It is self-declared: policies are guardrails against mistakes and prompt injection, not authentication.
/// </summary>
public static class AgentName
{
    public const string Default = "default";

    public static string FromEnvironment() => Normalize(Environment.GetEnvironmentVariable("UNSPOKEN_AGENT")) ?? Default;

    /// <summary>"Visual Studio Code" -> "visual-studio-code". Returns null for empty input.</summary>
    public static string? Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var sb = new StringBuilder();
        foreach (var c in raw.Trim().ToLowerInvariant())
        {
            sb.Append(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' ? c : '-');
        }

        var result = sb.ToString().Trim('-');
        return result.Length == 0 ? null : result[..Math.Min(result.Length, 40)];
    }
}

public static class SecretGenerator
{
    public const string Alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    public const string Symbols = Alnum + "!#$%&*+-=?@^_";
    public const string Hex = "0123456789abcdef";

    public static string Generate(int length, string charset)
    {
        if (length is < 8 or > 512)
        {
            throw new UnspokenException("Length must be between 8 and 512.", ExitCode.Usage);
        }

        var chars = charset switch
        {
            "alnum" => Alnum,
            "symbols" => Symbols,
            "hex" => Hex,
            _ => throw new UnspokenException($"Unknown charset '{charset}'. Use alnum, symbols or hex.", ExitCode.Usage),
        };
        return RandomNumberGenerator.GetString(chars, length);
    }
}

public sealed record EnvBinding(string EnvVar, string Secret);

public sealed record PreparedRun(
    IReadOnlyDictionary<string, string> Environment,
    IReadOnlyList<KeyValuePair<string, string>> Redactions,
    IReadOnlyList<string> Secrets);

/// <summary>
/// The single place where agent requests are checked against policy, so the shell and MCP paths
/// enforce exactly the same rules.
/// </summary>
public sealed class SecretBroker(UnspokenPaths paths, SessionStore session, AuditLog audit)
{
    public UnspokenPaths Paths { get; } = paths;
    public SessionStore Session { get; } = session;
    public AuditLog Audit { get; } = audit;

    /// <summary>How linked secrets reach their external source (replaceable in tests).</summary>
    public SecretSourceFactory SourceFactory { get; set; } = SecretResolver.DefaultFactory;

    public void RequireVault()
    {
        if (!SecretVault.Exists(Paths))
        {
            throw new UnspokenException("No vault yet. A human should run 'unspoken setup' in their own terminal.", ExitCode.Locked);
        }
    }

    public SecretVault OpenVault(bool writable)
    {
        RequireVault();
        var dek = Session.TryLoad(out _)
                  ?? throw new UnspokenException(
                      "The vault is locked. Ask the user to run 'unspoken unlock' in their own terminal.", ExitCode.Locked);
        try
        {
            return SecretVault.Open(Paths, dek, writable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public StatusInfo GetStatus(string version)
    {
        var initialized = SecretVault.Exists(Paths);
        if (initialized && Session.TryLoad(out var expires) is { } dek)
        {
            try
            {
                using var vault = SecretVault.Open(Paths, dek, writable: false);
                return new StatusInfo("unspoken", version, true, true, expires, vault.Count, Paths.DataDir, Paths.SessionProtection);
            }
            catch (UnspokenException)
            {
                // Stale session for a different vault: report as locked.
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dek);
            }
        }

        return new StatusInfo("unspoken", version, initialized, false, null, null, Paths.DataDir, Paths.SessionProtection);
    }

    /// <summary>Resolves, policy-checks and audits a run. Throws Denied / ApprovalRequired / NotFound / Locked.</summary>
    public PreparedRun PrepareRun(string agent, IEnumerable<EnvBinding> bindings, IEnumerable<string> tags, string command)
    {
        var resolved = new Dictionary<string, string>(StringComparer.Ordinal); // env var -> secret name
        using (var vault = OpenVault(writable: false))
        {
            foreach (var b in bindings)
            {
                if (!SecretName.IsValidEnvVar(b.EnvVar))
                {
                    throw new UnspokenException($"'{b.EnvVar}' is not a valid environment variable name.", ExitCode.Usage);
                }

                resolved[b.EnvVar] = SecretName.Validate(b.Secret);
            }

            foreach (var tag in tags)
            {
                foreach (var info in vault.List(tag).Where(i => vault.IsVisibleTo(agent, i.Name)))
                {
                    var envVar = SecretName.ToEnvVar(info.Name);
                    if (!SecretName.IsValidEnvVar(envVar))
                    {
                        throw new UnspokenException(
                            $"Secret '{info.Name}' can't become an env var name; bind it explicitly ({{\"NAME\": \"{info.Name}\"}}).",
                            ExitCode.Usage);
                    }

                    resolved.TryAdd(envVar, info.Name);
                }
            }
        }

        var prepared = PrepareSecrets(agent, resolved.Values.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), "run", command,
            $"cmd={command}");
        var env = resolved.ToDictionary(kv => kv.Key, kv => prepared.Environment[kv.Value], StringComparer.Ordinal);
        return new PreparedRun(env, prepared.Redactions, prepared.Secrets);
    }

    /// <summary>
    /// The shared authorization path for every way an agent uses secrets (run, HTTP, ...): existence, extra checks
    /// (e.g. host binding), policy, approvals, value resolution, redaction list and audit.
    /// Returns values keyed by secret name.
    /// </summary>
    public PreparedRun PrepareSecrets(string agent, IReadOnlyList<string> secrets, string action, string label, string detail,
        Action<SecretVault>? check = null)
    {
        List<KeyValuePair<string, string>> redactions;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        AccessResult access;

        using (var vault = OpenVault(writable: false))
        {
            foreach (var secret in secrets)
            {
                SecretName.Validate(secret);
                if (!vault.Contains(secret))
                {
                    throw new UnspokenException(
                        $"Secret '{secret}' not found. Ask the user to add it with 'unspoken set {secret}' in their own terminal.",
                        ExitCode.NotFound);
                }
            }

            try
            {
                check?.Invoke(vault);
            }
            catch (UnspokenException ex)
            {
                Audit.Record(action, ok: false, secret: string.Join(",", secrets), detail: $"denied {detail}: {ex.Message}", agent: agent);
                throw;
            }

            access = vault.Evaluate(agent, secrets);
            if (access.Decision == AccessDecision.Denied)
            {
                Audit.Record(action, ok: false, secret: string.Join(",", secrets), detail: $"denied {detail}", agent: agent);
                throw new UnspokenException(access.Reason!, ExitCode.Denied);
            }

            // Mask every local vault secret, not only the used ones (e.g. a value still sitting in a stray file).
            redactions = vault.AllValuesForRedaction().ToList();

            // Only fetch values (possibly from Azure Key Vault) once access is actually granted.
            if (access.Decision == AccessDecision.Allowed)
            {
                foreach (var secret in secrets)
                {
                    var value = SecretResolver.Resolve(vault, secret, SourceFactory);
                    values[secret] = value;
                    if (vault.GetLink(secret) is not null)
                    {
                        redactions.Add(new KeyValuePair<string, string>(secret, value));
                    }
                }
            }
        }

        if (access.Decision == AccessDecision.NeedsApproval)
        {
            string id;
            using (var vault = OpenVault(writable: true))
            {
                id = vault.CreateRequest(agent, access.NeedsApprovalFor, label);
                vault.Save();
            }

            var names = string.Join(", ", access.NeedsApprovalFor);
            Audit.Record("request", ok: true, secret: names, detail: $"id={id} {detail}", agent: agent);
            throw new ApprovalRequiredException(
                $"Human approval required for: {names}. Ask the user to run 'unspoken approve {id}' in their own terminal, then retry.",
                id, access.NeedsApprovalFor);
        }

        Audit.Record(action, ok: true, secret: secrets.Count > 0 ? string.Join(",", secrets) : null, detail: detail, agent: agent);
        return new PreparedRun(values, redactions, secrets);
    }

    /// <summary>For tests: replaces the network stack used by the HTTP broker.</summary>
    public HttpMessageHandler? HttpHandler { get; set; }

    /// <summary>Policy + approval + audit for one gateway tool call ("server.tool"). Throws Denied / ApprovalRequired.</summary>
    public void AuthorizeTool(string agent, string qualifiedTool)
    {
        var name = SecretVault.ToolPrefix + qualifiedTool;
        AccessResult access;
        using (var vault = OpenVault(writable: false))
        {
            access = vault.Evaluate(agent, [name]);
        }

        if (access.Decision == AccessDecision.Denied)
        {
            Audit.Record("tool", ok: false, detail: $"denied {qualifiedTool}", agent: agent);
            throw new UnspokenException(access.Reason!, ExitCode.Denied);
        }

        if (access.Decision == AccessDecision.NeedsApproval)
        {
            string id;
            using (var vault = OpenVault(writable: true))
            {
                id = vault.CreateRequest(agent, [name], $"tool {qualifiedTool}");
                vault.Save();
            }

            Audit.Record("request", ok: true, detail: $"id={id} tool {qualifiedTool}", agent: agent);
            throw new ApprovalRequiredException(
                $"Human approval required for tool '{qualifiedTool}'. Ask the user to run 'unspoken approve {id}' in their own terminal, then retry.",
                id, [name]);
        }

        Audit.Record("tool", ok: true, detail: qualifiedTool, agent: agent);
    }

    /// <summary>
    /// Launch data for a downstream MCP server: its environment (plain + secrets from the vault), its arguments with
    /// {{secret:NAME}} filled in, and the values to mask in everything it returns. The human configured this binding
    /// (with human proof), so agent secret policies don't apply here; tool rules apply per call.
    /// </summary>
    public (DownstreamServer Config, Dictionary<string, string> Env, List<string> Args, List<KeyValuePair<string, string>> Redactions)
        ResolveDownstream(string server)
    {
        using var vault = OpenVault(writable: false);
        var config = vault.Downstreams.TryGetValue(server, out var c)
            ? c
            : throw new UnspokenException($"No gateway server '{server}'.", ExitCode.NotFound);

        var env = new Dictionary<string, string>(config.Env, StringComparer.Ordinal);
        var redactions = vault.AllValuesForRedaction().ToList();
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string Value(string secret)
        {
            if (!values.TryGetValue(secret, out var v))
            {
                v = SecretResolver.Resolve(vault, secret, SourceFactory);
                values[secret] = v;
                redactions.Add(new KeyValuePair<string, string>(secret, v));
            }

            return v;
        }

        foreach (var (envVar, secret) in config.SecretEnv)
        {
            env[envVar] = Value(secret);
        }

        var args = config.Args.Select(a => HttpBroker.FillPlaceholders(a, Value)).ToList();
        Audit.Record("gateway", ok: true, secret: values.Count > 0 ? string.Join(",", values.Keys) : null, detail: $"start {server}");
        return (config, env, args, redactions);
    }

    /// <summary>
    /// Authorizes a brokered HTTP request: every referenced secret must be bound to the destination host, then the
    /// usual policy/approval checks run. Returns the request with secrets filled in (only Unspoken ever holds it).
    /// </summary>
    public (HttpRequestMessage Request, PreparedRun Prepared) PrepareHttp(string agent, BrokeredRequest request)
    {
        var destination = HttpBroker.ParseDestination(request.Url);
        var secrets = HttpBroker.ReferencedSecrets(request);
        var label = $"{request.Method.ToUpperInvariant()} {destination.Host}";
        var prepared = PrepareSecrets(agent, secrets, "http", label, $"{label}{HttpBroker.TemplatePath(request.Url)}",
            vault => HttpBroker.CheckBindings(destination, secrets.Select(s => (s, vault.AllowedHostsOf(s)))));
        return (HttpBroker.Build(request, prepared.Environment), prepared);
    }

    /// <summary>Creates a new random secret. Agents can never overwrite an existing one.</summary>
    public SecretInfo Generate(string agent, string name, int length, string charset, IReadOnlyList<string> tags,
        string? description, bool sensitive)
    {
        SecretName.Validate(name);
        var value = SecretGenerator.Generate(length, charset);
        using var vault = OpenVault(writable: true);
        if (vault.Contains(name))
        {
            throw new UnspokenException(
                $"Secret '{name}' already exists and agents can't overwrite secrets. The user can replace it with 'unspoken set {name} --force'.",
                ExitCode.Usage);
        }

        if (!vault.EffectivePolicy(agent).CanCreate)
        {
            Audit.Record("set", ok: false, secret: name, detail: "denied: policy forbids creating", agent: agent);
            throw new UnspokenException($"Policy for agent '{agent}' does not allow creating secrets.", ExitCode.Denied);
        }

        vault.Set(name, value, tags.Count > 0 ? tags : null, description, generated: true, sensitive: sensitive);
        vault.Save();
        Audit.Record("set", ok: true, secret: name, detail: "generated", agent: agent);
        return vault.Find(name)!;
    }
}
