using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Unspoken.Core;

namespace Unspoken.Cli;

internal sealed record ImportedServer(
    string Name,
    string OriginalName,
    DownstreamServer Config,
    List<(string Secret, string Value)> NewSecrets,
    JsonObject Sanitized);

internal sealed record ImportPlan(List<ImportedServer> Servers, List<string> Skipped);

/// <summary>Turns an existing mcp.json into gateway servers + vault secrets, without touching anything (pure).</summary>
internal static partial class GatewayImport
{
    public static ImportPlan Plan(JsonObject root, bool allEnv, ISet<string>? only, Func<string, bool> secretExists)
    {
        var plan = new ImportPlan([], []);
        var servers = root["servers"] as JsonObject ?? root["mcpServers"] as JsonObject ?? [];
        var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string SecretNameFor(string server, string suffix)
        {
            var raw = $"{server}-{suffix}".ToLowerInvariant().Replace('_', '-');
            var cleaned = InvalidNameChars().Replace(raw, "-").Trim('-');
            cleaned = cleaned.Length > 58 ? cleaned[..58] : cleaned;
            var name = cleaned;
            for (var i = 2; secretExists(name) || !taken.Add(name); i++)
            {
                name = $"{cleaned}-{i}";
            }

            return name;
        }

        foreach (var (originalName, node) in servers)
        {
            if (originalName.Equals(McpInstaller.ServerName, StringComparison.OrdinalIgnoreCase)
                || (only is { Count: > 0 } && !only.Contains(originalName)))
            {
                continue;
            }

            if (node is not JsonObject server)
            {
                plan.Skipped.Add($"{originalName} (not an object)");
                continue;
            }

            var type = Str(server["type"]) ?? "stdio";
            if (server.ToJsonString().Contains("${", StringComparison.Ordinal))
            {
                plan.Skipped.Add($"{originalName} (uses ${{...}} variables that only the client can resolve; add it with 'unspoken gateway add')");
                continue;
            }

            if (server["url"] is not null || type is "http" or "streamable-http" or "sse")
            {
                if (Str(server["url"]) is not { } url || !Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                    !(uri.Scheme == Uri.UriSchemeHttps || HostPattern.IsLoopback(uri.Host)) || uri.UserInfo.Length > 0)
                {
                    plan.Skipped.Add($"{originalName} (remote URL must be https)");
                    continue;
                }

                if (RemoteName(originalName) is not { } remoteName)
                {
                    plan.Skipped.Add($"{originalName} (can't make a valid gateway name)");
                    continue;
                }

                var remote = new DownstreamServer { Url = url, Transport = type == "sse" ? "sse" : null };
                var moved = new List<(string, string)>();
                var cleanHeaders = new JsonObject();
                foreach (var (header, valueNode) in server["headers"] as JsonObject ?? [])
                {
                    var value = Str(valueNode) ?? "";
                    var scheme = BearerPrefix().Match(value) is { Success: true } b ? b.Value : "";
                    var credential = value[scheme.Length..];
                    if ((allEnv || SecretKey().IsMatch(header) || TokenValue().IsMatch(credential)) && credential.Length >= SecretName.MinValueLength)
                    {
                        var secret = SecretNameFor(remoteName, header);
                        moved.Add((secret, credential));
                        value = $"{scheme}{{{{secret:{secret}}}}}";
                    }

                    remote.Headers[header] = value;
                    cleanHeaders[header] = value;
                }

                var sanitizedRemote = (JsonObject)server.DeepClone();
                if (server["headers"] is not null)
                {
                    sanitizedRemote["headers"] = cleanHeaders;
                }

                plan.Servers.Add(new ImportedServer(remoteName, originalName, remote, moved, sanitizedRemote));
                continue;
            }

            if (Str(server["command"]) is not { Length: > 0 } command)
            {
                plan.Skipped.Add($"{originalName} (no command)");
                continue;
            }

            string name;
            try
            {
                name = DownstreamName.Validate(NormalizeName(originalName));
            }
            catch (UnspokenException)
            {
                plan.Skipped.Add($"{originalName} (can't make a valid gateway name)");
                continue;
            }

            var config = new DownstreamServer { Command = command, Cwd = Str(server["cwd"]) };
            var secrets = new List<(string, string)>();
            var sanitized = (JsonObject)server.DeepClone();

            if (server["env"] is JsonObject env)
            {
                var sanitizedEnv = new JsonObject();
                foreach (var (key, valueNode) in env)
                {
                    var value = Str(valueNode) ?? valueNode?.ToJsonString() ?? "";
                    var looksSecret = (allEnv || SecretKey().IsMatch(key) || TokenValue().IsMatch(value)) && value.Length >= SecretName.MinValueLength;
                    if (looksSecret && SecretName.IsValidEnvVar(key))
                    {
                        var secret = SecretNameFor(name, key);
                        secrets.Add((secret, value));
                        config.SecretEnv[key] = secret;
                        sanitizedEnv[key] = $"{{{{secret:{secret}}}}}";
                    }
                    else
                    {
                        config.Env[key] = value;
                        sanitizedEnv[key] = value;
                    }
                }

                sanitized["env"] = sanitizedEnv;
            }

            var args = (server["args"] as JsonArray ?? []).Select(a => Str(a) ?? a?.ToJsonString() ?? "").ToList();
            for (var i = 0; i < args.Count; i++)
            {
                var arg = args[i];
                string? secretValue = null;
                Func<string, string>? rebuild = null;

                if (i > 0 && SecretFlag().IsMatch(args[i - 1]) && arg.Length >= SecretName.MinValueLength && !arg.StartsWith('-'))
                {
                    secretValue = arg;
                    rebuild = s => $"{{{{secret:{s}}}}}";
                }
                else if (SecretFlagWithValue().Match(arg) is { Success: true } m && m.Groups[2].Value.Length >= SecretName.MinValueLength)
                {
                    secretValue = m.Groups[2].Value;
                    var flag = m.Groups[1].Value;
                    rebuild = s => $"{flag}={{{{secret:{s}}}}}";
                }
                else if (TokenValue().IsMatch(arg))
                {
                    secretValue = arg;
                    rebuild = s => $"{{{{secret:{s}}}}}";
                }

                if (secretValue is not null && rebuild is not null)
                {
                    var secret = SecretNameFor(name, $"arg{i}");
                    secrets.Add((secret, secretValue));
                    args[i] = rebuild(secret);
                }
            }

            config.Args = args;
            sanitized["args"] = new JsonArray(args.Select(a => (JsonNode)JsonValue.Create(a)!).ToArray());
            plan.Servers.Add(new ImportedServer(name, originalName, config, secrets, sanitized));
        }

        return plan;
    }

    public static void Apply(SecretVault vault, ImportPlan plan)
    {
        foreach (var server in plan.Servers)
        {
            foreach (var (secret, value) in server.NewSecrets)
            {
                vault.Set(secret, value, ["mcp", server.Name], $"imported from MCP server '{server.OriginalName}'");
            }

            vault.SetDownstream(server.Name, server.Config);
        }
    }

    /// <summary>The original config with imported tokens replaced by {{secret:NAME}} placeholders (safe to keep as a backup).</summary>
    public static JsonObject SanitizedOriginal(JsonObject root, ImportPlan plan)
    {
        var copy = (JsonObject)root.DeepClone();
        var servers = copy["servers"] as JsonObject ?? copy["mcpServers"] as JsonObject;
        foreach (var server in plan.Servers)
        {
            if (servers is not null)
            {
                servers[server.OriginalName] = server.Sanitized.DeepClone();
            }
        }

        return copy;
    }

    internal static string NormalizeName(string name)
    {
        var lower = InvalidServerChars().Replace(name.ToLowerInvariant(), "-");
        lower = MultiDash().Replace(lower, "-").Trim('-');
        return lower.Length > 24 ? lower[..24].TrimEnd('-') : lower;
    }

    private static string? Str(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static string? RemoteName(string original)
    {
        try
        {
            return DownstreamName.Validate(NormalizeName(original));
        }
        catch (UnspokenException)
        {
            return null;
        }
    }

    [GeneratedRegex("^(Bearer|Basic|Token) ", RegexOptions.IgnoreCase)]
    private static partial Regex BearerPrefix();

    [GeneratedRegex("(?i)(token|secret|passw|pwd|api[_-]?key|apikey|auth|credential|private[_-]?key|access[_-]?key|connection[_-]?string|conn[_-]?str|dsn|database[_-]?url|cookie|session)")]
    private static partial Regex SecretKey();

    [GeneratedRegex(@"^(ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|sk-|sk_live_|sk_test_|rk_live_|xox[abporse]-|AKIA|ASIA|AIza|eyJ[A-Za-z0-9_-]{10,}\.)")]
    private static partial Regex TokenValue();

    [GeneratedRegex("^--?(token|api[-_]?key|password|secret|access[-_]?token|auth[-_]?token|key)$", RegexOptions.IgnoreCase)]
    private static partial Regex SecretFlag();

    /// <summary>"--api-key=VALUE": group 1 = flag, group 2 = value.</summary>
    [GeneratedRegex("^(--?[A-Za-z0-9_-]*(?:token|key|password|secret)[A-Za-z0-9_-]*)=(.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex SecretFlagWithValue();

    [GeneratedRegex("[^a-z0-9.-]")]
    private static partial Regex InvalidNameChars();

    [GeneratedRegex("[^a-z0-9-]")]
    private static partial Regex InvalidServerChars();

    [GeneratedRegex("-{2,}")]
    private static partial Regex MultiDash();
}

/// <summary>'unspoken gateway ...': manage the MCP servers Unspoken fronts.</summary>
internal static class GatewayCommands
{
    public static async Task<int> RunAsync(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "list" or "ls" => List(ctx),
            "add" => await AddAsync(ctx, args).ConfigureAwait(false),
            "rm" or "remove" => Remove(ctx, args),
            "test" => await TestAsync(ctx, args).ConfigureAwait(false),
            "login" => await LoginAsync(ctx, args).ConfigureAwait(false),
            "import" => Import(ctx, args),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    private static int List(Context ctx)
    {
        using var vault = ctx.OpenVault(writable: false);
        if (vault.Downstreams.Count == 0)
        {
            Terminal.Info("No gateway servers. Import your existing ones: unspoken gateway import .vscode/mcp.json");
            return 0;
        }

        foreach (var (name, s) in vault.Downstreams)
        {
            Console.WriteLine($"{name}{(s.Enabled ? "" : "  (disabled)")}");
            Console.WriteLine(s.IsRemote ? $"  url: {s.Url}" : $"  command: {s.Command} {string.Join(' ', s.Args)}");
            foreach (var (header, value) in s.Headers)
            {
                Console.WriteLine($"  header {header}: {value}");
            }
            foreach (var (envVar, secret) in s.SecretEnv)
            {
                Console.WriteLine($"  env {envVar} <- secret {secret}");
            }

            if (s.Env.Count > 0)
            {
                Console.WriteLine($"  env (plain): {string.Join(", ", s.Env.Keys)}");
            }
        }

        Terminal.Info("Agents see their tools as <server>__<tool>. Restrict them with: unspoken policy set <agent> --tool-deny 'server.tool_*'");
        return 0;
    }

    /// <summary>
    /// unspoken gateway add &lt;name&gt; [--env VAR=secret]... [--set VAR=value]... [--cwd dir] -- &lt;command&gt; [args]
    /// unspoken gateway add &lt;name&gt; --url https://... [--header "Name=value with {{secret:NAME}}"]...
    /// </summary>
    private static async Task<int> AddAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--env", "--set", "--cwd", "--url", "--header", "--client-id", "--scope"], ["--oauth", "--sse"]);
        var url = a.Get("--url");
        if (a.Positionals.Count != 1 || (url is null) == (a.Rest.Count == 0) || ((a.Has("--oauth") || a.Has("--sse")) && url is null))
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var name = DownstreamName.Validate(a.Positionals[0]);
        var config = url is not null
            ? new DownstreamServer { Url = url, Transport = a.Has("--sse") ? "sse" : null }
            : new DownstreamServer { Command = a.Rest[0], Args = a.Rest.Skip(1).ToList(), Cwd = a.Get("--cwd") };
        foreach (var spec in a.GetAllRaw("--header"))
        {
            var (key, value) = SplitPair(spec, "--header Name=value");
            config.Headers[key] = value;
        }
        foreach (var spec in a.GetAllRaw("--env"))
        {
            var (key, value) = SplitPair(spec, "--env VAR=secret-name");
            config.SecretEnv[key] = value;
        }

        foreach (var spec in a.GetAllRaw("--set"))
        {
            var (key, value) = SplitPair(spec, "--set VAR=value");
            config.Env[key] = value;
        }

        using (var current = ctx.OpenVault(writable: false))
        {
            foreach (var secret in config.SecretEnv.Values.Concat(HttpBroker.ReferencedSecrets(new BrokeredRequest
                     {
                         Method = "GET", Url = "https://x/", Body = string.Join(' ', config.Args.Concat(config.Headers.Values)),
                     })))
            {
                if (!current.Contains(secret))
                {
                    throw new UnspokenException($"Secret '{secret}' not found. Store it first: unspoken set {secret}", ExitCode.NotFound);
                }
            }
        }

        using (var vault = HumanGate.Open(ctx, $"Adding gateway server '{name}' ({config.Url ?? config.Command})", writable: true))
        {
            vault.SetDownstream(name, config);
            vault.Save();
        }

        var secrets = config.SecretEnv.Values.Concat(HttpBroker.ReferencedSecrets(new BrokeredRequest
        {
            Method = "GET", Url = "https://x/", Body = string.Join(' ', config.Args.Concat(config.Headers.Values)),
        })).Distinct().ToList();
        ctx.Audit.Record("gateway", ok: true, secret: secrets.Count > 0 ? string.Join(",", secrets) : null,
            detail: config.IsRemote ? $"add {name} url={new Uri(config.Url!).Host}" : $"add {name} cmd={Path.GetFileName(config.Command)}");
        if (a.Has("--oauth"))
        {
            await SignInAsync(ctx, name, a.Get("--client-id"), a.Get("--scope")).ConfigureAwait(false);
        }

        Terminal.Info($"Added '{name}'. Check it: unspoken gateway test {name}. AI tools pick it up on their next restart.");
        return 0;
    }

    /// <summary>unspoken gateway login &lt;name&gt; [--client-id id] [--scope s]: (re-)sign in to a remote server with OAuth.</summary>
    private static async Task<int> LoginAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--client-id", "--scope"], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken gateway login <name> [--client-id id] [--scope s]", ExitCode.Usage);
        }

        await SignInAsync(ctx, a.Positionals[0], a.Get("--client-id"), a.Get("--scope")).ConfigureAwait(false);
        return 0;
    }

    internal static async Task SignInAsync(Context ctx, string name, string? clientId, string? scope, Func<Uri, Task>? openBrowser = null)
    {
        DownstreamServer config;
        using (var vault = ctx.OpenVault(writable: false))
        {
            config = vault.Downstreams.TryGetValue(name, out var c) ? c : throw new UnspokenException($"No gateway server '{name}'.", ExitCode.NotFound);
        }

        if (!config.IsRemote)
        {
            throw new UnspokenException($"'{name}' is a local server; only remote (--url) servers sign in.", ExitCode.Usage);
        }

        var url = new Uri(config.Url!);
        var http = ctx.Broker.OAuthHttp;
        var oauth = config.OAuth is { } existing && clientId is null && scope is null
            ? existing
            : await McpOAuth.DiscoverAsync(http, url, clientId, scope, CancellationToken.None).ConfigureAwait(false);
        Terminal.Info($"Sign in to '{name}' in your browser ({new Uri(oauth.AuthorizationEndpoint).Host}). Waiting up to 5 minutes...");
        var tokens = await McpOAuth.SignInAsync(http, oauth, url, openBrowser ?? OpenBrowserAsync, CancellationToken.None).ConfigureAwait(false);

        using (var vault = ctx.OpenVault(writable: true))
        {
            SecretBroker.StoreOAuthTokens(vault, name, vault.Downstreams[name], oauth, tokens);
            vault.Save();
        }

        ctx.Audit.Record("gateway", ok: true, secret: DownstreamOAuth.AccessSecret(name), detail: $"oauth login {name}");
        Terminal.Info($"Signed in. The tokens are in the vault ({DownstreamOAuth.AccessSecret(name)}" +
                      $"{(tokens.RefreshToken is null ? "; no refresh token, so sign in again when it expires" : ", renewed automatically")}).");
    }

    private static Task OpenBrowserAsync(Uri url)
    {
        Terminal.Info($"If no browser opens, visit: {url}");
        try
        {
            var psi = OperatingSystem.IsWindows() ? new System.Diagnostics.ProcessStartInfo(url.ToString()) { UseShellExecute = true }
                : new System.Diagnostics.ProcessStartInfo(OperatingSystem.IsMacOS() ? "open" : "xdg-open", url.ToString());
            System.Diagnostics.Process.Start(psi)?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // No browser here: the printed URL works from any browser on this machine.
        }

        return Task.CompletedTask;
    }

    private static int Remove(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken gateway rm <name>", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: true);
        if (!vault.RemoveDownstream(a.Positionals[0]))
        {
            throw new UnspokenException($"No gateway server '{a.Positionals[0]}'.", ExitCode.NotFound);
        }

        vault.Save();
        ctx.Audit.Record("gateway", ok: true, detail: $"rm {a.Positionals[0]}");
        Terminal.Info("Removed. (Its secrets stay in the vault; delete them with 'unspoken rm' if no longer needed.)");
        return 0;
    }

    private static async Task<int> TestAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken gateway test <name>", ExitCode.Usage);
        }

        var name = a.Positionals[0];
        await using var gateway = new McpGateway(ctx.Broker);
        await gateway.EnsureStartedAsync(CancellationToken.None).ConfigureAwait(false);
        if (gateway.Problems.TryGetValue(name, out var problem) || gateway.Problems.TryGetValue("*", out problem))
        {
            Terminal.Info($"'{name}' failed: {problem}");
            return (int)ExitCode.Error;
        }

        var tools = gateway.Tools.Where(t => t.Server.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        if (!gateway.RunningServers.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            throw new UnspokenException($"No gateway server '{name}'.", ExitCode.NotFound);
        }

        Terminal.Info($"'{name}' is working: {tools.Count} tools.");
        foreach (var (_, tool) in tools)
        {
            Console.WriteLine($"  {name}{McpGateway.Separator}{tool["name"]!.GetValue<string>()}");
        }

        return 0;
    }

    /// <summary>Moves tokens out of an existing mcp.json into the vault and points the file at Unspoken.</summary>
    private static int Import(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--agent", "--only"], ["--all-env", "--dry-run"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var file = a.Positionals[0];
        if (!File.Exists(file))
        {
            throw new UnspokenException($"File not found: {file}", ExitCode.NotFound);
        }

        var root = McpInstaller.ReadJsonObject(file);
        ImportPlan plan;
        using (var current = ctx.OpenVault(writable: false))
        {
            plan = GatewayImport.Plan(root, a.Has("--all-env"), a.GetAll("--only").ToHashSet(StringComparer.Ordinal), current.Contains);
        }

        foreach (var s in plan.Servers)
        {
            Terminal.Info($"  {s.OriginalName} -> gateway '{s.Name}': {s.Config.Url ?? s.Config.Command} " +
                          $"({s.NewSecrets.Count} secret(s) to move: {string.Join(", ", s.NewSecrets.Select(x => x.Secret))})");
        }

        foreach (var skipped in plan.Skipped)
        {
            Terminal.Info($"  skipped {skipped}");
        }

        if (plan.Servers.Count == 0)
        {
            Terminal.Info("Nothing to import.");
            return 0;
        }

        if (a.Has("--dry-run"))
        {
            Terminal.Info("Dry run: nothing changed.");
            return 0;
        }

        using (var vault = HumanGate.Open(ctx, $"Importing {plan.Servers.Count} MCP server(s) from {Path.GetFileName(file)}", writable: true))
        {
            GatewayImport.Apply(vault, plan);
            vault.Save();
        }

        var agent = AgentName.Normalize(a.Get("--agent")) ?? McpInstaller.GuessAgent(file);
        McpInstaller.RewriteForGateway(file, plan.Servers.Select(s => s.OriginalName), agent, McpInstaller.ServerCommand(),
            Environment.GetEnvironmentVariable("UNSPOKEN_HOME"), GatewayImport.SanitizedOriginal(root, plan));

        var moved = plan.Servers.Sum(s => s.NewSecrets.Count);
        ctx.Audit.Record("gateway", ok: true, detail: $"import {plan.Servers.Count} servers, {moved} secrets from {Path.GetFileName(file)}");
        Terminal.Info($"Imported {plan.Servers.Count} server(s) and moved {moved} secret(s) into the vault.");
        Terminal.Info($"{file} now lists only 'unspoken' (agent '{agent}'). Backup without secrets: {file}.unspoken.bak");
        Terminal.Info("If this file was ever committed to git or synced, rotate those tokens: they may still exist in history.");
        Terminal.Info("Restart or reload your AI tool.");
        return 0;
    }

    private static (string Key, string Value) SplitPair(string spec, string usage)
    {
        var eq = spec.IndexOf('=', StringComparison.Ordinal);
        return eq > 0 ? (spec[..eq], spec[(eq + 1)..]) : throw new UnspokenException($"Expected {usage}.", ExitCode.Usage);
    }

    private const string Usage = """
        Usage:
          unspoken gateway import <mcp.json> [--dry-run] [--only name1,name2] [--all-env] [--agent name]   [human proof]
                Moves tokens from an existing MCP config into the vault and points the file at Unspoken.
          unspoken gateway add <name> [--env VAR=secret]... [--set VAR=value]... [--cwd dir] -- <command> [args]   [human proof]
                Args may contain {{secret:NAME}}.
          unspoken gateway add <name> --url https://host/mcp [--header "Authorization=Bearer {{secret:NAME}}"]...   [human proof]
                A remote server (MCP Streamable HTTP; add --sse for the legacy HTTP+SSE transport). Credentials go only to that
                URL; redirects are not followed.
          unspoken gateway add <name> --url https://host/mcp --oauth [--client-id id] [--scope s]   [human proof]
          unspoken gateway login <name>   Sign in (again) with OAuth in your browser; tokens go into the vault and renew themselves.
          unspoken gateway list | test <name> | rm <name>
        Agents see downstream tools as <name>__<tool>. Per-tool rules: unspoken policy set <agent> --tool-deny 'name.delete_*'
        """;
}
