using System.Globalization;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Agent policies, sensitive secrets and approvals. Rule of thumb: tightening security only needs an unlocked
/// vault; loosening it (approve, unprotect, policy changes) needs the master password, so a prompt-injected agent
/// can't grant itself access.
/// </summary>
internal static class PolicyCommands
{
    public static int Protect(Context ctx, string[] rest, bool sensitive)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException($"Usage: unspoken {(sensitive ? "protect" : "unprotect")} <name>", ExitCode.Usage);
        }

        var name = a.Positionals[0];
        using var vault = sensitive
            ? ctx.OpenVault(writable: true)
            : HumanGate.Open(ctx, $"Removing protection from '{name}'", writable: true);
        vault.SetSensitive(name, sensitive);
        vault.Save();
        ctx.Audit.Record(sensitive ? "protect" : "unprotect", ok: true, secret: name);
        Terminal.Info(sensitive
            ? $"'{name}' is now sensitive: every agent use needs your approval."
            : $"'{name}' no longer needs approval (agent policies still apply).");
        return 0;
    }

    public static int Policy(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "list" or "ls" => ListPolicies(ctx, args),
            "set" => SetPolicy(ctx, args),
            "rm" or "remove" => RemovePolicy(ctx, args),
            _ => throw new UnspokenException(PolicyUsage, ExitCode.Usage),
        };
    }

    public static int Requests(Context ctx, string[] rest)
    {
        ParsedArgs.Parse(rest, [], []);
        using var vault = ctx.OpenVault(writable: false);
        var requests = vault.PendingRequests();
        var grants = vault.ActiveGrants();
        if (requests.Count == 0)
        {
            Terminal.Info("No pending approval requests.");
        }

        foreach (var r in requests)
        {
            var age = (int)(DateTimeOffset.UtcNow - r.Created).TotalMinutes;
            Console.WriteLine($"{r.Id}  agent={r.Agent}  secrets={string.Join(",", r.Secrets)}  cmd={r.Command ?? "-"}  ({age} min ago)");
        }

        if (grants.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("Active approvals:");
            foreach (var g in grants)
            {
                Console.WriteLine($"  {g.Agent} -> {g.Secret} until {g.Expires.ToLocalTime():HH:mm}{(g.Scope is null ? "" : "  (one exact command)")}");
            }
        }

        if (requests.Count > 0)
        {
            Terminal.Info("Approve with 'unspoken approve <id> [--for 15m]', reject with 'unspoken deny <id>'.");
        }

        return 0;
    }

    public static int Approve(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--for"], ["--window-child", "--any-command"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken approve <id> [--for 15m] [--any-command]", ExitCode.Usage);
        }

        if (a.Has("--window-child"))
        {
            return ApprovalWindow.Run(ctx, a.Positionals[0]);
        }

        var duration = a.Get("--for") is { } f ? Duration.Parse(f) : TimeSpan.FromMinutes(ConfigStore.Load(ctx.Paths).ApprovalMinutes);
        var id = a.Positionals[0];
        using var vault = HumanGate.Open(ctx, $"Approving request {id}", writable: true);
        var request = vault.FindRequest(id)
                      ?? throw new UnspokenException($"No pending request '{id}' (requests expire after 1 hour).", ExitCode.NotFound);

        Terminal.Info($"Agent '{request.Agent}' wants to use: {string.Join(", ", request.Secrets)}  (command: {ApprovalScope.Clean(request.Command ?? "-")})");
        if (ApprovalScope.IsTooLongToReview(request.Command))
        {
            throw new UnspokenException(TooLongToApprove, ExitCode.Denied);
        }

        var anyCommand = a.Has("--any-command") || request.Scope is null;
        var what = anyCommand ? "any use of these secrets" : "exactly this command";
        if (!Terminal.Confirm($"Allow {what} for {Duration.Format(duration)}?", defaultYes: false))
        {
            Terminal.Info("Not approved.");
            return (int)ExitCode.Denied;
        }

        vault.Approve(id, duration, anyCommand);
        vault.Save();
        ctx.Audit.Record("approve", ok: true, secret: string.Join(",", request.Secrets),
            detail: $"id={id} for={Duration.Format(duration)}{(anyCommand && request.Scope is not null ? " any-command" : "")}", agent: request.Agent);
        Terminal.Info($"Approved {what} for {Duration.Format(duration)}. Tell your agent to retry.");
        return 0;
    }

    internal const string TooLongToApprove =
        "This command is too long to show in full, so it can't be approved (you'd be approving text you can't see). Deny it and " +
        "ask the agent to put the work in a script file and run that instead.";

    public static int Deny(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken deny <id>", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: true);
        var request = vault.FindRequest(a.Positionals[0]);
        if (request is null || !vault.Deny(request.Id))
        {
            throw new UnspokenException($"No pending request '{a.Positionals[0]}'.", ExitCode.NotFound);
        }

        vault.Save();
        ctx.Audit.Record("deny", ok: true, secret: string.Join(",", request.Secrets), detail: $"id={request.Id}", agent: request.Agent);
        Terminal.Info("Request denied.");
        return 0;
    }

    private static int ListPolicies(Context ctx, string[] rest)
    {
        ParsedArgs.Parse(rest, [], []);
        using var vault = ctx.OpenVault(writable: false);
        var names = vault.Policies.Keys.ToList();
        if (!names.Contains(AgentName.Default, StringComparer.OrdinalIgnoreCase))
        {
            names.Insert(0, AgentName.Default);
        }

        foreach (var name in names)
        {
            var p = vault.Policies.TryGetValue(name, out var own) ? own : new AgentPolicy();
            var builtIn = vault.Policies.ContainsKey(name) ? "" : "  (built-in)";
            Console.WriteLine($"{name}{builtIn}");
            Console.WriteLine($"  allow:   {Show(p.Allow)}");
            Console.WriteLine($"  deny:    {Show(p.Deny)}");
            Console.WriteLine($"  approve: {Show(p.Approve)}");
            Console.WriteLine($"  create:  {(p.CanCreate ? "yes" : "no")}");
            Console.WriteLine($"  tools allow: {Show(p.ToolAllow)}   deny: {Show(p.ToolDeny)}   approve: {Show(p.ToolApprove)}");
            if (p.Attest is { } attest)
            {
                Console.WriteLine($"  attest:  must run under {string.Join(" / ", attest.Executables)}" +
                                  (attest.Publisher is null ? "" : $", signed by {attest.Publisher} (Windows)"));
            }
            else if (!string.Equals(name, AgentName.Default, StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("  attest:  none - self-declared name, any agent can claim it");
            }
        }

        Terminal.Info("Agents without their own policy use 'default'. Secrets marked sensitive always need approval.");
        return 0;

        static string Show(List<string> list) => list.Count == 0 ? "(none)" : string.Join(", ", list);
    }

    private static int SetPolicy(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--allow", "--deny", "--approve", "--create", "--tool-allow", "--tool-deny", "--tool-approve",
            "--attest", "--attest-exe", "--attest-publisher"], ["--reset"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(PolicyUsage, ExitCode.Usage);
        }

        var agent = AgentName.Normalize(a.Positionals[0]) ?? throw new UnspokenException("Invalid agent name.", ExitCode.Usage);
        using var vault = HumanGate.Open(ctx, $"Changing the policy for '{agent}'", writable: true);
        var policy = !a.Has("--reset") && vault.Policies.TryGetValue(agent, out var existing)
            ? existing
            : new AgentPolicy();

        if (a.Get("--allow") is not null)
        {
            policy.Allow = Patterns(a.GetAll("--allow"));
        }

        if (a.Get("--deny") is not null)
        {
            policy.Deny = Patterns(a.GetAll("--deny"));
        }

        if (a.Get("--approve") is not null)
        {
            policy.Approve = Patterns(a.GetAll("--approve"));
        }

        if (a.Get("--tool-allow") is not null)
        {
            policy.ToolAllow = Patterns(a.GetAll("--tool-allow"));
        }

        if (a.Get("--tool-deny") is not null)
        {
            policy.ToolDeny = Patterns(a.GetAll("--tool-deny"));
        }

        if (a.Get("--tool-approve") is not null)
        {
            policy.ToolApprove = Patterns(a.GetAll("--tool-approve"));
        }

        if (a.Get("--create") is { } create)
        {
            policy.CanCreate = create.ToLowerInvariant() switch
            {
                "yes" or "true" or "on" => true,
                "no" or "false" or "off" => false,
                _ => throw new UnspokenException("--create takes yes or no.", ExitCode.Usage),
            };
        }

        if (a.Get("--attest") is { } preset)
        {
            policy.Attest = AttestationPresets.Get(preset);
        }

        if (a.Get("--attest-exe") is not null)
        {
            policy.Attest = new AgentAttestation { Executables = a.GetAll("--attest-exe"), Publisher = a.Get("--attest-publisher") };
        }
        else if (a.Get("--attest-publisher") is { } publisher)
        {
            (policy.Attest ?? throw new UnspokenException("--attest-publisher needs --attest-exe (or --attest vscode).", ExitCode.Usage))
                .Publisher = publisher;
        }

        vault.SetPolicy(agent, policy);
        vault.RevokeGrants(agent); // new rules start clean
        vault.Save();
        ctx.Audit.Record("policy", ok: true, detail: string.Create(CultureInfo.InvariantCulture,
            $"agent={agent} allow={string.Join("|", policy.Allow)} deny={string.Join("|", policy.Deny)} approve={string.Join("|", policy.Approve)} create={policy.CanCreate} " +
            $"tool-allow={string.Join("|", policy.ToolAllow)} tool-deny={string.Join("|", policy.ToolDeny)} tool-approve={string.Join("|", policy.ToolApprove)}"));
        Terminal.Info($"Policy for '{agent}' saved.");
        if (policy.Attest is null && !string.Equals(agent, AgentName.Default, StringComparison.OrdinalIgnoreCase))
        {
            Terminal.Warn($"'{agent}' is a self-declared name: any agent can claim it (UNSPOKEN_AGENT, --agent, MCP client name) and get " +
                          $"this policy and its approvals. Keep 'default' at least as strict, or bind the name to a program: " +
                          $"unspoken policy set {agent} --attest vscode   (or --attest-exe <program>).");
        }

        return 0;
    }

    private static int RemovePolicy(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken policy rm <agent>", ExitCode.Usage);
        }

        var agent = AgentName.Normalize(a.Positionals[0]) ?? "";
        using var vault = HumanGate.Open(ctx, $"Removing the policy for '{agent}'", writable: true);
        if (!vault.RemovePolicy(agent))
        {
            throw new UnspokenException($"No policy for '{agent}'.", ExitCode.NotFound);
        }

        vault.RevokeGrants(agent);
        vault.Save();
        ctx.Audit.Record("policy", ok: true, detail: $"agent={agent} removed");
        Terminal.Info($"Removed. '{agent}' now follows the 'default' policy.");
        return 0;
    }

    private static List<string> Patterns(List<string> values) =>
        values.Count == 1 && values[0].Equals("none", StringComparison.OrdinalIgnoreCase) ? [] : values;

    private const string PolicyUsage = """
        Usage:
          unspoken policy list
          unspoken policy set <agent|default> [--allow p,..] [--deny p,..] [--approve p,..] [--create yes|no]
                              [--tool-allow t,..] [--tool-deny t,..] [--tool-approve t,..] [--reset]
          unspoken policy rm <agent>
        Patterns: name globs (OPENAI_*, *-staging) or tag:<tag>. Use 'none' for an empty list.
        Example: unspoken policy set copilot --allow tag:dev,tag:staging --deny tag:prod --create no
        """;
}
