using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Cli;

/// <summary>
/// Signing in to an Unspoken Hub. Teams on a Hub then work like folder teams: 'unspoken team create|join https://hub/team'.
/// The Hub only stores what this device already encrypted and signed.
/// </summary>
internal static class HubCommands
{
    public static async Task<int> RunAsync(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "list";
        var args = rest.Length > 0 ? rest[1..] : [];
        return sub switch
        {
            "login" => await LoginAsync(ctx, args).ConfigureAwait(false),
            "list" or "ls" => List(ctx),
            "logout" => Logout(ctx, args),
            "policy" => Policy(ctx),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    private static async Task<int> LoginAsync(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], ["--token-stdin"]);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException(Usage, ExitCode.Usage);
        }

        var baseUrl = HubClient.NormalizeHubUrl(a.Positionals[0]);
        var credentialRef = HubClient.CredentialName(baseUrl);
        HubLogin login;
        string credential;
        if (a.Has("--token-stdin") || HubClient.Discover(baseUrl).Authority is null)
        {
            credential = !Host.Current.StdinIsTerminal
                ? Terminal.ReadAllStdin(TimeSpan.FromSeconds(5)).Trim()
                : new string(Terminal.ReadSecret("Device token from the Hub admin (hidden): ")).Trim();
            if (!credential.StartsWith("uhd_", StringComparison.Ordinal))
            {
                throw new UnspokenException("That doesn't look like a Hub device token (uhd_...).", ExitCode.Usage);
            }

            login = new HubLogin { Url = baseUrl, Auth = HubLogin.Device, CredentialRef = credentialRef };
        }
        else
        {
            var (authority, clientId, scope) = HubClient.Discover(baseUrl);
            Terminal.RequireInteractive("Signing in");
            credential = await HubClient.DeviceCodeLoginAsync(authority!, clientId!, scope!, message => Terminal.Info(message))
                .ConfigureAwait(false);
            login = new HubLogin { Url = baseUrl, Auth = HubLogin.Oidc, CredentialRef = credentialRef, Authority = authority, ClientId = clientId, Scope = scope };
        }

        var teams = HubClient.Teams(baseUrl, HubClient.TokenProvider(login, credential));
        login.Policy = HubClient.FetchPolicy(baseUrl, HubClient.TokenProvider(login, credential)) ?? new OrgPolicy { Fetched = DateTimeOffset.UtcNow };
        using (var vault = ctx.OpenVault(writable: true))
        {
            vault.Set(credentialRef, credential, description: $"Unspoken Hub sign-in for {baseUrl}", sensitive: true);
            vault.SetHub(login);
            vault.Save();
        }

        ctx.Audit.Record("hub", ok: true, detail: $"login {baseUrl} via {login.Auth}");
        Terminal.Info($"Signed in to {baseUrl} ({login.Auth}). Teams you may use there: {(teams.Count == 0 ? "(none yet)" : string.Join(", ", teams))}");
        Terminal.Info($"Create or join one: unspoken team create <name> {baseUrl}/<team>   |   unspoken team join {baseUrl}/<team>");
        return 0;
    }

    private static int List(Context ctx)
    {
        using var vault = ctx.OpenVault(writable: false);
        if (vault.Hubs.Count == 0)
        {
            Terminal.Info("Not signed in to any Hub. Sign in: unspoken hub login https://hub.example.com");
            return 0;
        }

        foreach (var hub in vault.Hubs.Values)
        {
            var teams = vault.Teams.Where(t => t.Value.Folder.StartsWith(hub.Url + "/", StringComparison.OrdinalIgnoreCase)).Select(t => t.Key);
            Console.WriteLine($"{hub.Url}  ({hub.Auth})  teams here: {string.Join(", ", teams)}");
        }

        return 0;
    }

    private static int Logout(Context ctx, string[] rest)
    {
        var a = ParsedArgs.Parse(rest, [], []);
        if (a.Positionals.Count != 1)
        {
            throw new UnspokenException("Usage: unspoken hub logout <hub-url>", ExitCode.Usage);
        }

        var baseUrl = HubClient.NormalizeHubUrl(a.Positionals[0]);
        using var vault = ctx.OpenVault(writable: true);
        var login = vault.Hubs.TryGetValue(baseUrl, out var l) ? l : throw new UnspokenException($"Not signed in to {baseUrl}.", ExitCode.NotFound);
        vault.RemoveHub(baseUrl);
        vault.Remove(login.CredentialRef);
        vault.Save();
        ctx.Audit.Record("hub", ok: true, detail: $"logout {baseUrl}");
        Terminal.Info($"Signed out of {baseUrl}; its credential is deleted from this vault.");
        return 0;
    }

    /// <summary>Re-fetches and shows each organization's agent-policy baseline (tightening only).</summary>
    private static int Policy(Context ctx)
    {
        using var vault = ctx.OpenVault(writable: true);
        if (vault.Hubs.Count == 0)
        {
            Terminal.Info("Not signed in to any Hub; no organization policy applies.");
            return 0;
        }

        foreach (var problem in HubClient.RefreshPolicies(vault))
        {
            Terminal.Warn(problem);
        }

        vault.Save();
        foreach (var hub in vault.Hubs.Values)
        {
            var policy = hub.Policy;
            Console.WriteLine($"{hub.Url}  policy v{policy?.Version ?? 0}, fetched {policy?.Fetched.ToLocalTime():yyyy-MM-dd HH:mm}");
            foreach (var (agent, p) in policy?.Agents ?? [])
            {
                Console.WriteLine($"  {agent}: deny [{string.Join(", ", p.Deny)}]  approve [{string.Join(", ", p.Approve)}]  " +
                                  $"tool-deny [{string.Join(", ", p.ToolDeny)}]  tool-approve [{string.Join(", ", p.ToolApprove)}]" +
                                  (p.CanCreate ? "" : "  no secret creation") + (p.Attest is { } a ? $"  attest {string.Join("|", a.Executables)}" : ""));
            }
        }

        Terminal.Info("Organization policies only add restrictions on top of yours (see: unspoken policy list).");
        return 0;
    }

    private const string Usage = """
        Usage:
          unspoken hub login <hub-url>                 Single sign-on (opens a code to enter in your browser); hosted: <hub-url>/t/<organization>
          unspoken hub login <hub-url> --token-stdin   With a device token from the Hub admin (CI agents, machines without SSO)
          unspoken hub list | logout <hub-url>
          unspoken hub policy                          Re-fetch and show your organizations' agent-policy baselines (also on unlock)
        Then: unspoken team create <name> <hub-url>/<team>   or   unspoken team join <hub-url>/<team>
        """;
}
