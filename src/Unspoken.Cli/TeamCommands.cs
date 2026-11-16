using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Shared team vaults in a plain folder. Admitting members and exposing local secrets to the team need human proof;
/// tightening (remove, leave) doesn't. Team secrets reach agents only through 'link', so policies and approvals apply.
/// </summary>
internal static class TeamCommands
{
    public static int Run(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "list" or "ls" => List(ctx, args),
            "create" => Create(ctx, args),
            "join" => Join(ctx, args),
            "requests" => Requests(ctx, args),
            "invite" or "admit" => Invite(ctx, args),
            "remove" or "kick" => RemoveMember(ctx, args),
            "sync" => Sync(ctx, args),
            "secrets" => Secrets(ctx, args),
            "history" => History(ctx, args),
            "set" => Set(ctx, args),
            "share" => Share(ctx, args),
            "rm" => RemoveSecret(ctx, args),
            "leave" => Leave(ctx, args),
            "require" => Require(ctx, args),
            "policy" => Policy(ctx, args),
            "approvals" => Approvals(ctx, args),
            "approve" => Approve(ctx, args),
            "deny" => Deny(ctx, args),
            "repair" => Repair(ctx, args),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    private static int Repair(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team repair <team>   [human proof]");
        using var vault = HumanGate.Open(ctx, $"Accepting the shared folder's membership history for team '{team}'", writable: true);
        var r = TeamVault.Repair(vault, team);
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"repair {team} head {r.OldHead}->{r.NewHead} lost={r.LostChanges.Count} moved={r.MovedFiles.Count}");
        if (!r.Diverged && r.MovedFiles.Count == 0 && r.PolicyRolledBackTo is null)
        {
            Terminal.Info($"Nothing to repair: team '{team}' matches what this device verified.");
            return 0;
        }

        Terminal.Info($"Team '{team}' now follows the folder's verified log (entry {r.NewHead}; this device had verified up to {r.OldHead}).");
        if (r.MovedFiles.Count > 0)
        {
            Terminal.Info($"Moved conflicted copies to log-conflicts/: {string.Join(", ", r.MovedFiles)}");
        }

        foreach (var lost in r.LostChanges)
        {
            Terminal.Warn($"Your change {lost} was lost in the conflict. Do it again (for 'add': the member runs 'unspoken team sync' to re-file " +
                          "their request, then you invite them again; for 'remove': run 'unspoken team remove' again).");
        }

        if (r.Diverged && r.LostChanges.Count == 0)
        {
            Terminal.Warn("Entries this device had verified are gone and none of them were yours. If no other admin expected that, " +
                          "someone with folder access may have rolled the team back: check 'unspoken team history' with the other admins.");
        }

        if (r.PolicyRolledBackTo is { } version)
        {
            Terminal.Warn($"The approval rules went back to version {version}. Check them: unspoken team policy {team}");
        }

        return 0;
    }

    private static int Require(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 3 || !int.TryParse(a.Positionals[2], NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            throw new UnspokenException("Usage: unspoken team require <team> <name-glob|tag:t> <admins>   (0 removes the rule)", ExitCode.Usage);
        }

        var (team, pattern) = (a.Positionals[0], a.Positionals[1]);
        bool loosening;
        using (var current = ctx.OpenVault(writable: false))
        {
            loosening = TeamVault.IsLoosening(current, team, pattern, n);
        }

        using var vault = loosening
            ? HumanGate.Open(ctx, $"Lowering team approvals for '{pattern}' in '{team}' to {n}", writable: true)
            : ctx.OpenVault(writable: true);
        TeamVault.SetRule(vault, team, pattern, n);
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"require {team} {pattern} {n}");
        Terminal.Info(n == 0
            ? $"Removed the approval rule for '{pattern}' in team '{team}'."
            : $"Every use of '{pattern}' in team '{team}' now needs {n} admin approval(s), on every member's device.");
        return 0;
    }

    private static int Policy(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team policy <team>");
        using var vault = ctx.OpenVault(writable: false);
        var rules = TeamVault.Rules(vault, team);
        if (rules.Count == 0)
        {
            Terminal.Info($"No approval rules. Add one: unspoken team require {team} 'tag:prod' 2");
        }

        foreach (var r in rules)
        {
            Console.WriteLine($"{r.Pattern,-32} {r.Approvals} admin approval(s)");
        }

        return 0;
    }

    private static int Approvals(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team approvals <team>");
        using var vault = ctx.OpenVault(writable: false);
        var items = TeamVault.Approvals(vault, team);
        if (items.Count == 0)
        {
            Terminal.Info("No pending team approval requests.");
        }

        foreach (var i in items)
        {
            var state = i.Approved ? "approved" : $"{i.Votes}/{i.Required}";
            Console.WriteLine($"{i.Id}  {i.Secret,-28} by {i.Member,-24} {i.Requested.ToLocalTime():HH:mm}  {state}" +
                              (i.Yours ? "  (yours)" : i.VotedByYou ? "  (you approved)" : ""));
        }

        return 0;
    }

    private static int Approve(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--for"], []);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team approve <team> <id> [--for 15m]   [human proof]", ExitCode.Usage);
        }

        var (team, id) = (a.Positionals[0], a.Positionals[1]);
        var duration = a.Get("--for") is { } f ? Duration.Parse(f) : TimeSpan.FromMinutes(ConfigStore.Load(ctx.Paths).ApprovalMinutes);
        using var vault = HumanGate.Open(ctx, $"Approving team request {id} in '{team}' for {Duration.Format(duration)}", writable: false);
        var info = TeamVault.Approve(vault, team, id, duration);
        ctx.Audit.Record("team", ok: true, secret: info.Secret, detail: $"approve {team} {id} for={Duration.Format(duration)} member={info.Member}");
        Terminal.Info(info.Approved
            ? $"Approved: {info.Member} may use '{info.Secret}' for {Duration.Format(duration)} once the folder syncs."
            : $"Your approval is in ({info.Votes}/{info.Required}). Another admin still has to approve.");
        return 0;
    }

    private static int Deny(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team deny <team> <id>", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: false);
        if (!TeamVault.DenyRequest(vault, a.Positionals[0], a.Positionals[1]))
        {
            throw new UnspokenException($"No team approval request '{a.Positionals[1]}'.", ExitCode.NotFound);
        }

        ctx.Audit.Record("team", ok: true, detail: $"deny {a.Positionals[0]} {a.Positionals[1]}");
        Terminal.Info("Withdrawn (request and any approvals deleted).");
        return 0;
    }

    private static int Create(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--as"], []);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team create <name> <shared-folder> [--as <your member name>]", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: true);
        var info = TeamVault.CreateTeam(vault, a.Positionals[0], a.Positionals[1], a.Get("--as"));
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"create {info.Name} {info.Folder}");
        Terminal.Info($"Created team '{info.Name}' in {info.Folder}. You are its admin ({info.Members[0].Name}).");
        Terminal.Info(TeamStores.IsRemote(info.Folder)
            ? $"Teammates (or your other computers) join with: unspoken team join {info.Folder}"
            : "Teammates (or your other computers) join with: unspoken team join \"<the folder on their machine>\"");
        Terminal.Info($"Add secrets: unspoken team set {info.Name} <name>   or share a local one: unspoken team share {info.Name} <name>");
        return 0;
    }

    private static int Join(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--name", "--as"], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken team join <shared-folder> [--name <local team name>] [--as <your member name>]", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: true);
        var join = TeamVault.Join(vault, a.Positionals[0], a.Get("--name"), a.Get("--as"));
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"join {join.Team} member={join.MemberId}");
        if (join.AlreadyMember)
        {
            Terminal.Info($"This device is already a member of '{join.Team}'. Link its secrets: unspoken link --all {join.Team}");
            return 0;
        }

        Terminal.Info($"Asked to join '{join.Team}'. Read this code to a team admin over a channel you trust (call, in person):");
        Terminal.Info();
        Console.WriteLine($"    {join.Code}");
        Terminal.Info();
        Terminal.Info($"They run: unspoken team invite {join.Team} <your name> --code {join.Code}");
        Terminal.Info($"Then, once the folder has synced: unspoken team sync {join.Team}");
        return 0;
    }

    private static int Requests(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team requests <team>");
        using var vault = ctx.OpenVault(writable: false);
        var pending = TeamVault.PendingJoins(vault, team);
        if (pending.Count == 0)
        {
            Terminal.Info("No pending join requests.");
            return 0;
        }

        foreach (var p in pending)
        {
            Console.WriteLine($"{p.Name,-32} id={p.MemberId}  requested {p.Requested.ToLocalTime():yyyy-MM-dd HH:mm}");
        }

        Terminal.Info($"Admit one (only with the code they read to you): unspoken team invite {team} <name|id> --code XXXX-XXXX-XXXX");
        return 0;
    }

    private static int Invite(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--code"], ["--admin"]);
        if (a.Positionals.Count != 2 || a.Get("--code") is not { } code)
        {
            throw new UnspokenException("Usage: unspoken team invite <team> <member name|id> --code XXXX-XXXX-XXXX [--admin]   [human proof]",
                ExitCode.Usage);
        }

        var (team, member) = (a.Positionals[0], a.Positionals[1]);
        using var vault = HumanGate.Open(ctx, $"Letting '{member}' into team '{team}'{(a.Has("--admin") ? " as an admin" : "")}", writable: true);
        TeamMemberInfo added;
        try
        {
            added = TeamVault.Invite(vault, team, member, code, a.Has("--admin"));
        }
        catch (UnspokenException ex)
        {
            ctx.Audit.Record("team", ok: false, detail: $"invite {team} {member}: {ex.Message}");
            throw;
        }

        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"invite {team} {added.Name} id={added.Id}{(added.Admin ? " admin" : "")}");
        Terminal.Info($"'{added.Name}' is now a member of '{team}' and can read its secrets after their next 'unspoken team sync {team}'.");
        return 0;
    }

    private static int RemoveMember(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--rotate-generated"]);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team remove <team> <member name|id> [--rotate-generated]", ExitCode.Usage);
        }

        var team = a.Positionals[0];
        using var vault = ctx.OpenVault(writable: true);
        var result = TeamVault.Remove(vault, team, a.Positionals[1], a.Has("--rotate-generated"));
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"remove {team} {result.Member} epoch={result.Epoch} rotated={result.Rotated.Count}");
        Terminal.Info($"Removed '{result.Member}'. New team key (epoch {result.Epoch}): they can't read anything written from now on.");
        var notRotated = result.Exposed.Except(result.Rotated, StringComparer.OrdinalIgnoreCase).ToList();
        if (result.Rotated.Count > 0)
        {
            Terminal.Info($"Regenerated: {string.Join(", ", result.Rotated)} (update the systems that use them).");
        }

        if (notRotated.Count > 0)
        {
            Terminal.Warn($"They could see these values before. Rotate them at their source, then 'unspoken team set {team} <name> --force': " +
                          string.Join(", ", notRotated));
        }

        Terminal.Info("Also revoke their access to the shared folder itself.");
        return 0;
    }

    private static int Sync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        using var vault = ctx.OpenVault(writable: true);
        var teams = a.Positionals.Count > 0 ? a.Positionals.ToList() : vault.Teams.Keys.ToList();
        if (teams.Count == 0)
        {
            Terminal.Info("No teams. Create one (unspoken team create <name> <folder>) or join one (unspoken team join <folder>).");
            return 0;
        }

        var failed = 0;
        foreach (var team in teams)
        {
            try
            {
                var r = TeamVault.Sync(vault, team);
                ctx.Audit.Record("team", ok: true, detail: $"sync {team} epoch={r.Epoch} resealed={r.Resealed} ignored={r.Ignored}");
                if (r.StillPending)
                {
                    Terminal.Info($"{team}: still waiting for an admin to confirm your join request.");
                    continue;
                }

                Terminal.Info($"{team}: verified. {r.Members} members, {r.Secrets} secrets, epoch {r.Epoch}" +
                              (r.Resealed > 0 ? $", moved {r.Resealed} of your entries to the current key" : "") + ".");
                if (r.Joined)
                {
                    Terminal.Info($"  You're in. Link its secrets for your agents: unspoken link --all {team}");
                }

                if (r.Ignored > 0)
                {
                    Terminal.Warn($"{team}: ignored {r.Ignored} file(s) that failed verification (old key, unknown writer, or tampered).");
                }

                if (r.Conflicts.Count > 0)
                {
                    Terminal.Warn($"{team}: unexpected files in log/ (sync conflict?): {string.Join(", ", r.Conflicts)}");
                }
            }
            catch (UnspokenException ex)
            {
                failed++;
                ctx.Audit.Record("team", ok: false, detail: $"sync {team}: {ex.Message}");
                Terminal.Warn($"{team}: {ex.Message}");
            }
        }

        vault.Save();
        return failed > 0 ? (int)ExitCode.Error : 0;
    }

    private static int List(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--json"]);
        using var vault = ctx.OpenVault(writable: false);
        var teams = TeamVault.List(vault).ToList();
        if (a.Has("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(teams, UnspokenJson.Default.ListTeamInfo));
            return 0;
        }

        if (teams.Count == 0)
        {
            Terminal.Info("No teams. Create one (unspoken team create <name> <folder>) or join one (unspoken team join <folder>).");
            return 0;
        }

        foreach (var t in teams)
        {
            Console.WriteLine($"{t.Name}  {t.Folder}{(t.Pending ? "  [join pending]" : "")}  epoch {t.Epoch}");
            foreach (var m in t.Members)
            {
                Console.WriteLine($"    {m.Name,-32} {m.Id}{(m.Admin ? "  admin" : "")}{(m.You ? "  (you)" : "")}");
            }

            if (t.Problem is not null)
            {
                Terminal.Warn($"{t.Name}: {t.Problem}");
            }
        }

        return 0;
    }

    private static int Secrets(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--json"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken team secrets <team> [--json]", ExitCode.Usage);
        }

        using var vault = ctx.OpenVault(writable: false);
        var (all, hidden) = TeamVault.SecretsAndHidden(vault, a.Positionals[0]);
        var items = all.ToList();
        if (a.Has("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(items, UnspokenJson.Default.ListTeamSecretInfo));
            return 0;
        }

        var linked = vault.List().Where(i => i.LinkedTo?.StartsWith(a.Positionals[0] + ":", StringComparison.OrdinalIgnoreCase) == true)
            .Select(i => i.LinkedTo![(a.Positionals[0].Length + 1)..]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var s in items)
        {
            if (s.Deleted)
            {
                Console.WriteLine($"{s.Name,-32} {s.Updated.ToLocalTime():yyyy-MM-dd HH:mm}  deleted by {s.Writer}");
                continue;
            }

            Console.WriteLine($"{s.Name,-32} {s.Updated.ToLocalTime():yyyy-MM-dd HH:mm}  by {s.Writer}" +
                              (s.Generated ? "  (generated)" : "") + (linked.Contains(s.Name) ? "" : "  [not linked here]"));
        }

        if (hidden > 0)
        {
            Terminal.Info($"{hidden} protected secret(s) not shown: the Hub releases them to this device only after team approval " +
                          $"(link and use them by name: unspoken link <local-name> {a.Positionals[0]}/<name>).");
        }
        else if (items.Count(s => !s.Deleted) == 0)
        {
            Terminal.Info($"No secrets yet. Add one: unspoken team set {a.Positionals[0]} <name>");
        }

        return 0;
    }

    private static int History(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team history <team>");
        using var vault = ctx.OpenVault(writable: false);
        foreach (var h in TeamVault.History(vault, team))
        {
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"#{h.Seq,-4} {h.Ts.ToLocalTime():yyyy-MM-dd HH:mm}  {h.By,-28} {h.Action,-7} {h.Member ?? "-",-28} epoch {h.Epoch}"));
        }

        Terminal.Info("Every entry above is signed by an admin and hash-chained; the whole log verified.");
        return 0;
    }

    private static int Set(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--tag", "--desc", "--length", "--charset"], ["--generate", "--force"]);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException(
                "Usage: unspoken team set <team> <name> [--generate [--length 32] [--charset alnum|symbols|hex]] [--desc d] [--tag t] [--force]\n" +
                "The value is typed hidden, piped on stdin, or generated - never passed as an argument.", ExitCode.Usage);
        }

        var (team, name) = (a.Positionals[0], SecretName.Validate(a.Positionals[1]));
        bool exists;
        using (var current = ctx.OpenVault(writable: false))
        {
            exists = TeamVault.Exists(current, team, name);
        }

        if (exists && !a.Has("--force"))
        {
            throw new UnspokenException($"'{name}' already exists in team '{team}'. Add --force to replace it for everyone (needs human proof).",
                ExitCode.Usage);
        }

        var gateKey = exists ? HumanGate.Require(ctx, $"Replacing '{name}' for everyone in team '{team}'") : null;
        try
        {
            var (value, generated) = Commands.ReadValue(a, name);
            using var vault = gateKey is null ? ctx.OpenVault(writable: true) : SecretVault.Open(ctx.Paths, gateKey, writable: true);
            TeamVault.Put(vault, team, name, value, a.Get("--desc"), a.GetAll("--tag"), generated);
            vault.Save();
            ctx.Audit.Record("team", ok: true, secret: name, detail: $"set {team}{(exists ? " (replaced)" : "")}{(generated ? " generated" : "")}");
            Terminal.Info($"Stored '{name}' in team '{team}', signed by you.");
            if (!vault.Contains(name))
            {
                Terminal.Info($"Use it here: unspoken link {name} {team}/{name}");
            }
        }
        finally
        {
            if (gateKey is not null)
            {
                CryptographicOperations.ZeroMemory(gateKey);
            }
        }

        return 0;
    }

    private static int Share(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, ["--as"], ["--force"]);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team share <team> <local-secret> [--as <team name>] [--force]   [human proof]", ExitCode.Usage);
        }

        var (team, local) = (a.Positionals[0], a.Positionals[1]);
        var name = SecretName.Validate(a.Get("--as") ?? local);
        var dek = HumanGate.Require(ctx, $"Sharing '{local}' with everyone in team '{team}'");
        try
        {
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            var info = vault.Find(local) ?? throw new UnspokenException($"Secret '{local}' not found.", ExitCode.NotFound);
            if (TeamVault.Exists(vault, team, name) && !a.Has("--force"))
            {
                throw new UnspokenException($"'{name}' already exists in team '{team}'. Add --force to replace it.", ExitCode.Usage);
            }

            var value = SecretResolver.Resolve(vault, local, ctx.Broker.SourceFactory);
            TeamVault.Put(vault, team, name, value, info.Description, info.Tags.ToList(), info.Generated);
            vault.Save();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }

        ctx.Audit.Record("team", ok: true, secret: local, detail: $"share {team} as {name}");
        Terminal.Info($"Shared '{local}' with team '{team}' as '{name}'.");
        return 0;
    }

    private static int RemoveSecret(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 2)
        {
            throw new UnspokenException("Usage: unspoken team rm <team> <name>   [human proof]", ExitCode.Usage);
        }

        var (team, name) = (a.Positionals[0], a.Positionals[1]);
        using var vault = HumanGate.Open(ctx, $"Deleting '{name}' for everyone in team '{team}'", writable: false);
        if (!TeamVault.Delete(vault, team, name))
        {
            throw new UnspokenException($"'{name}' not found in team '{team}'.", ExitCode.NotFound);
        }

        ctx.Audit.Record("team", ok: true, secret: name, detail: $"rm {team}");
        Terminal.Info($"Deleted '{name}' from team '{team}' (a signed deletion record shows it was you). Secrets linked to it stop working.");
        return 0;
    }

    private static int Leave(Context ctx, string[] rest)
    {
        var team = OneTeam(rest, "unspoken team leave <team>");
        using var vault = ctx.OpenVault(writable: true);
        TeamVault.Leave(vault, team);
        vault.Save();
        ctx.Audit.Record("team", ok: true, detail: $"leave {team}");
        Terminal.Info($"Forgot team '{team}' on this device. An admin still has to remove you from the team: unspoken team remove {team} <you>");
        return 0;
    }

    private static string OneTeam(string[] rest, string usage)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        return a.Positionals.Count == 1 ? a.Positionals[0] : throw new UnspokenException($"Usage: {usage}", ExitCode.Usage);
    }

    private const string Usage = """
        Usage:
          unspoken team create <name> <shared-folder> [--as <member name>]
          unspoken team join <shared-folder> [--name <local name>] [--as <member name>]   prints a confirmation code
          unspoken team requests <team>                           pending join requests
          unspoken team invite <team> <member> --code <code> [--admin]                     [human proof]
          unspoken team remove <team> <member> [--rotate-generated]                         new team key
          unspoken team sync [<team>]                             verify the folder, finish joining
          unspoken team list [--json] | secrets <team> [--json] | history <team>
          unspoken team set <team> <name> [--generate] [--force]  store a team secret     [--force: human proof]
          unspoken team share <team> <local-secret> [--as name]   copy a local secret in  [human proof]
          unspoken team rm <team> <name>                                                    [human proof]
          unspoken team leave <team>                              forget the team on this device
          unspoken team require <team> <name-glob|tag:t> <n>      Hub teams: n admins must approve each use (0 removes) [lowering: human proof]
          unspoken team policy <team> | approvals <team> | deny <team> <id>
          unspoken team approve <team> <id> [--for 15m]           admins; never your own request          [human proof]
          unspoken team repair <team>                             after a sync conflict in log/           [human proof]
        Agents use team secrets after you link them: unspoken link --all <team>
        """;
}
