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
    IReadOnlyList<string> Secrets,
    IReadOnlyDictionary<string, string>? ExtraEnv = null,
    IReadOnlyList<string>? Leases = null,
    IReadOnlyList<string>? AllowedHosts = null,
    string Sandbox = "proxy");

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
    public SecretSourceFactory SourceFactory { get; set; } = SecretResolver.NoExternalSources;

    /// <summary>How dynamic secrets are minted and revoked (replaceable in tests).</summary>
    public SecretMinterFactory MinterFactory { get; set; } = SecretResolver.NoMinters;

    /// <summary>Verifies agents whose policy has an attestation rule. Without one, such agents are refused.</summary>
    public IAgentAttestor? Attestor { get; set; }

    /// <summary>Talks to OAuth servers of remote gateway servers (replaceable in tests).</summary>
    public HttpClient OAuthHttp { get; set; } = McpOAuth.DefaultHttp;

    /// <summary>Stores fresh OAuth tokens of a gateway server as (sensitive) vault secrets; the caller saves.</summary>
    public static void StoreOAuthTokens(SecretVault vault, string server, DownstreamServer config, DownstreamOAuth oauth, OAuthTokens tokens)
    {
        vault.Set(DownstreamOAuth.AccessSecret(server), tokens.AccessToken, ["mcp", server], $"OAuth access token for gateway server '{server}'",
            sensitive: true);
        if (tokens.RefreshToken is { } refresh)
        {
            vault.Set(DownstreamOAuth.RefreshSecret(server), refresh, ["mcp", server], $"OAuth refresh token for gateway server '{server}'",
                sensitive: true);
        }

        oauth.ExpiresAt = tokens.ExpiresAt;
        config.OAuth = oauth;
        config.Headers["Authorization"] = $"Bearer {{{{secret:{DownstreamOAuth.AccessSecret(server)}}}}}";
        vault.SetDownstream(server, config);
    }

    /// <summary>Refreshes a gateway server's OAuth token shortly before it expires (needs a refresh token).</summary>
    private void RefreshOAuthIfDue(string server)
    {
        using var vault = OpenVault(writable: true);
        if (!vault.Downstreams.TryGetValue(server, out var config) || config.OAuth is not { } oauth ||
            oauth.ExpiresAt is not { } expires || expires > DateTimeOffset.UtcNow.AddMinutes(2))
        {
            return;
        }

        if (!vault.Contains(DownstreamOAuth.RefreshSecret(server)))
        {
            throw new UnspokenException($"The sign-in for gateway server '{server}' expired. Sign in again: unspoken gateway login {server}");
        }

        OAuthTokens tokens;
        try
        {
            tokens = McpOAuth.RefreshAsync(OAuthHttp, oauth, vault.GetValueForInjection(DownstreamOAuth.RefreshSecret(server)), new Uri(config.Url!),
                CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is UnspokenException or HttpRequestException or TaskCanceledException)
        {
            Audit.Record("gateway", ok: false, detail: $"oauth refresh {server}: {ex.Message}");
            throw new UnspokenException($"Couldn't renew the sign-in for gateway server '{server}' ({ex.Message}). Sign in again: unspoken gateway login {server}");
        }

        StoreOAuthTokens(vault, server, config, oauth, tokens);
        vault.Save();
        Audit.Record("gateway", ok: true, secret: DownstreamOAuth.AccessSecret(server), detail: $"oauth refresh {server}");
    }

    private readonly Dictionary<string, AttestationResult> _attested = new(StringComparer.Ordinal);

    /// <summary>Refuses a self-declared agent name that its policy's attestation rule can't confirm (likely spoofed).</summary>
    private void RequireAttested(SecretVault vault, string agent)
    {
        if (vault.EffectivePolicy(agent).Attest is not { } rule)
        {
            return;
        }

        // The calling process tree doesn't change during this process's life (e.g. the MCP server), so check once per rule.
        var key = string.Join('|', rule.Executables) + "|" + rule.Publisher;
        if (!_attested.TryGetValue(key, out var result))
        {
            result = Attestor?.Check(rule) ?? new AttestationResult(false, "attestation isn't available in this build");
            _attested[key] = result;
        }

        if (!result.Verified)
        {
            Audit.Record("attest", ok: false, detail: $"agent name '{agent}' not confirmed: {result.Evidence}", agent: agent);
            throw new UnspokenException(
                $"Agent '{agent}' could not be verified ({result.Evidence}), so the request was refused. If this really is {agent}, " +
                "the user can check the rule with 'unspoken policy list'; otherwise something is using its name.", ExitCode.Denied);
        }
    }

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
        catch (UnspokenException ex) when (ex.Code == ExitCode.Locked && Session.TryLoad(out _) is { } fresh)
        {
            // 'unlock' rotates the data key: it may have replaced the session between our two reads. Retry once.
            try
            {
                return SecretVault.Open(Paths, fresh, writable);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fresh);
            }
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
    /// <param name="args">The full command line (program first). With <paramref name="cwd"/> it binds approvals to exactly this command.</param>
    public PreparedRun PrepareRun(string agent, IEnumerable<EnvBinding> bindings, IEnumerable<string> tags, string command,
        IReadOnlyList<string>? args = null, string? cwd = null)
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

        var scoped = args is { Count: > 0 } && CommandScoped();
        var prepared = PrepareSecrets(agent, resolved.Values.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), "run",
            args is { Count: > 0 } ? ApprovalScope.Display(args[0], args.Skip(1), cwd ?? Environment.CurrentDirectory) : ApprovalScope.Clean(command),
            $"cmd={command}",
            scope: scoped ? ApprovalScope.ForRun(args![0], args.Skip(1), cwd ?? Environment.CurrentDirectory) : null);
        var env = resolved.ToDictionary(kv => kv.Key, kv => prepared.Environment[kv.Value], StringComparer.Ordinal);
        foreach (var (key, value) in prepared.ExtraEnv ?? new Dictionary<string, string>())
        {
            env.TryAdd(key, value); // explicit bindings win over a dynamic secret's companions (PGUSER, ...)
        }

        return new PreparedRun(env, prepared.Redactions, prepared.Secrets, prepared.ExtraEnv, prepared.Leases, prepared.AllowedHosts, prepared.Sandbox);
    }

    /// <summary>
    /// The shared authorization path for every way an agent uses secrets (run, HTTP, ...): existence, extra checks
    /// (e.g. host binding), policy, approvals, value resolution, redaction list and audit.
    /// Returns values keyed by secret name.
    /// </summary>
    public PreparedRun PrepareSecrets(string agent, IReadOnlyList<string> secrets, string action, string label, string detail,
        Action<SecretVault>? check = null, string? scope = null)
    {
        List<KeyValuePair<string, string>> redactions;
        List<string> allowedHosts;
        string sandbox;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var extraEnv = new Dictionary<string, string>(StringComparer.Ordinal);
        var leases = new List<DynamicLease>();
        AccessResult access;

        SweepExpiredLeases();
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

            RequireAttested(vault, agent);

            try
            {
                check?.Invoke(vault);
            }
            catch (UnspokenException ex)
            {
                Audit.Record(action, ok: false, secret: string.Join(",", secrets), detail: $"denied {detail}: {ex.Message}", agent: agent);
                throw;
            }

            access = vault.Evaluate(agent, secrets, scope);
            if (access.Decision == AccessDecision.Denied)
            {
                Audit.Record(action, ok: false, secret: string.Join(",", secrets), detail: $"denied {detail}", agent: agent);
                throw new UnspokenException(access.Reason!, ExitCode.Denied);
            }

            // Mask every local vault secret, not only the used ones (e.g. a value still sitting in a stray file).
            redactions = vault.AllValuesForRedaction().ToList();
            allowedHosts = secrets.SelectMany(vault.AllowedHostsOf).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            sandbox = vault.Sandbox;

            // Only fetch values (possibly from Azure Key Vault) once access is actually granted.
            if (access.Decision == AccessDecision.Allowed)
            {
                try
                {
                    ResolveAll(vault, agent, secrets, action, detail, values, extraEnv, redactions, leases);
                }
                catch
                {
                    // A later secret failed: don't leave credentials minted for this call alive.
                    RecordLeases(leases);
                    Revoke(leases);
                    throw;
                }
            }
        }

        RecordLeases(leases);

        if (access.Decision == AccessDecision.NeedsApproval)
        {
            string id;
            using (var vault = OpenVault(writable: true))
            {
                id = vault.CreateRequest(agent, access.NeedsApprovalFor, label, scope);
                vault.Save();
            }

            var names = string.Join(", ", access.NeedsApprovalFor);
            Audit.Record("request", ok: true, secret: names, detail: $"id={id} {detail}", agent: agent);
            throw new ApprovalRequiredException(
                $"Human approval required for: {names}. Ask the user to run 'unspoken approve {id}' in their own terminal, then retry.",
                id, access.NeedsApprovalFor, scope);
        }

        Audit.Record(action, ok: true, secret: secrets.Count > 0 ? string.Join(",", secrets) : null, detail: detail, agent: agent);
        return new PreparedRun(values, redactions, secrets, extraEnv, leases.Select(l => l.Id).ToList(), allowedHosts, sandbox);
    }

    private void ResolveAll(SecretVault vault, string agent, IReadOnlyList<string> secrets, string action, string detail,
        Dictionary<string, string> values, Dictionary<string, string> extraEnv, List<KeyValuePair<string, string>> redactions,
        List<DynamicLease> leases)
    {
        foreach (var secret in secrets)
        {
            try
            {
                if (vault.GetDynamic(secret) is { } dynamic)
                {
                    var ttl = TimeSpan.FromMinutes(Math.Clamp(dynamic.TtlMinutes, 1, 720));
                    var minted = MinterFactory(dynamic, vault.GetValueForInjection, SourceLookup(vault)).Mint(ttl);
                    values[secret] = minted.Value;
                    redactions.Add(new KeyValuePair<string, string>(secret, minted.Value));
                    foreach (var (key, value) in minted.Env)
                    {
                        extraEnv[key] = value;
                    }

                    foreach (var (key, value) in minted.SecretEnv ?? new Dictionary<string, string>())
                    {
                        extraEnv[key] = value;
                        redactions.Add(new KeyValuePair<string, string>(secret, value));
                    }

                    if (minted.Handle is { } handle)
                    {
                        leases.Add(new DynamicLease
                        {
                            Id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)), Secret = secret, Handle = handle,
                            Created = DateTimeOffset.UtcNow, Expires = minted.Expires, Config = dynamic,
                        });
                    }

                    Audit.Record("mint", ok: true, secret: secret, detail: $"{dynamic.Kind} until {minted.Expires:HH:mm:ss}Z", agent: agent);
                    continue;
                }

                var resolved = SecretResolver.Resolve(vault, secret, SourceFactory);
                values[secret] = resolved;
                if (vault.GetLink(secret) is not null)
                {
                    redactions.Add(new KeyValuePair<string, string>(secret, resolved));
                }
            }
            catch (UnspokenException ex)
            {
                Audit.Record(action, ok: false, secret: secret, detail: $"{detail}: {ex.Message}", agent: agent);
                throw;
            }
        }
    }

    private static Func<string, SourceConfig?> SourceLookup(SecretVault vault) =>
        name => vault.Sources.TryGetValue(name, out var c) ? c : null;

    private void RecordLeases(List<DynamicLease> leases)
    {
        if (leases.Count == 0)
        {
            return;
        }

        using var vault = OpenVault(writable: true);
        foreach (var lease in leases.Where(l => !vault.Leases.Any(x => x.Id == l.Id)))
        {
            vault.AddLease(lease);
        }

        vault.Save();
    }

    /// <summary>Revokes what a run minted (drops temporary logins, revokes Vault leases). Failures stay for the sweep.</summary>
    public void Release(PreparedRun run)
    {
        if (run.Leases is not { Count: > 0 } ids)
        {
            return;
        }

        List<DynamicLease> leases;
        using (var vault = OpenVault(writable: false))
        {
            leases = vault.Leases.Where(l => ids.Contains(l.Id)).ToList();
        }

        Revoke(leases);
    }

    public IReadOnlyList<DynamicLease> ActiveLeases()
    {
        using var vault = OpenVault(writable: false);
        return vault.Leases.ToList();
    }

    /// <summary>Revokes leases past their expiry (left over after a crash or a failed revoke). Returns how many were revoked.</summary>
    public int SweepExpiredLeases(bool all = false)
    {
        List<DynamicLease> due;
        using (var vault = OpenVault(writable: false))
        {
            due = vault.Leases.Where(l => all || l.Expires <= DateTimeOffset.UtcNow).ToList();
        }

        return due.Count == 0 ? 0 : Revoke(due);
    }

    private int Revoke(List<DynamicLease> leases)
    {
        if (leases.Count == 0)
        {
            return 0;
        }

        var done = new List<string>();
        using (var vault = OpenVault(writable: false))
        {
            foreach (var lease in leases)
            {
                try
                {
                    MinterFactory(lease.Config, vault.GetValueForInjection, SourceLookup(vault)).Revoke(lease.Handle);
                    done.Add(lease.Id);
                    Audit.Record("revoke", ok: true, secret: lease.Secret, detail: lease.Config.Kind);
                }
                catch (UnspokenException ex)
                {
                    Audit.Record("revoke", ok: false, secret: lease.Secret, detail: $"{lease.Config.Kind}: {ex.Message}");
                }
            }
        }

        if (done.Count > 0)
        {
            using var vault = OpenVault(writable: true);
            foreach (var id in done)
            {
                vault.RemoveLease(id);
            }

            vault.Save();
        }

        return done.Count;
    }

    /// <summary>For tests: replaces the network stack used by the HTTP broker.</summary>
    public HttpMessageHandler? HttpHandler { get; set; }

    private bool CommandScoped()
    {
        using var vault = OpenVault(writable: false);
        return vault.ApprovalScope != ApprovalScope.Secret;
    }

    /// <summary>Policy + approval + audit for one gateway tool call ("server.tool"). Throws Denied / ApprovalRequired.</summary>
    public void AuthorizeTool(string agent, string qualifiedTool)
    {
        var name = SecretVault.ToolPrefix + qualifiedTool;
        AccessResult access;
        using (var vault = OpenVault(writable: false))
        {
            RequireAttested(vault, agent);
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
    public (DownstreamServer Config, Dictionary<string, string> Env, List<string> Args, Dictionary<string, string> Headers,
        List<KeyValuePair<string, string>> Redactions) ResolveDownstream(string server)
    {
        RefreshOAuthIfDue(server);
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
        var headers = config.Headers.ToDictionary(h => h.Key, h => HttpBroker.FillPlaceholders(h.Value, Value), StringComparer.OrdinalIgnoreCase);
        Audit.Record("gateway", ok: true, secret: values.Count > 0 ? string.Join(",", values.Keys) : null, detail: $"start {server}");
        return (config, env, args, headers, redactions);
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
        var inContent = HttpBroker.ContentSecrets(request);
        var prepared = PrepareSecrets(agent, secrets, "http", ApprovalScope.Clean(HttpBroker.Describe(request)),
            $"{label}{HttpBroker.TemplatePath(request.Url)}",
            vault =>
            {
                HttpBroker.CheckBindings(destination, secrets.Select(s => (s, vault.AllowedHostsOf(s))));
                HttpBroker.CheckPlacement(inContent, vault.AllowsInBody);
            },
            CommandScoped() ? ApprovalScope.ForHttp(request.Method, request.Url, HttpBroker.ContentTemplate(request)) : null);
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
