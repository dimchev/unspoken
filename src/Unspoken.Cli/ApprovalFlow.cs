using System.Globalization;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// When an agent needs approval: open a separate approval window (which the agent can't read or type into),
/// let the agent's call wait, and continue automatically once the human approves.
/// </summary>
internal static class ApprovalFlow
{
    /// <param name="argv">The full command line (program first); approvals are bound to it and the working folder.</param>
    public static Task<PreparedRun> PrepareAsync(SecretBroker broker, string agent, IReadOnlyList<EnvBinding> bindings,
        IReadOnlyList<string> tags, string command, Func<string, bool>? openWindow = null, CancellationToken cancellationToken = default,
        IReadOnlyList<string>? argv = null, string? cwd = null) =>
        WithApprovalAsync(broker, agent, () => broker.PrepareRun(agent, bindings, tags, command, argv, cwd), openWindow, cancellationToken);

    /// <summary>
    /// Runs <paramref name="attempt"/>; if it needs approval (local pop-up, or team admins), waits and retries once approved.
    /// A use can need both: first the local approval, then the team's.
    /// </summary>
    public static async Task<T> WithApprovalAsync<T>(SecretBroker broker, string agent, Func<T> attempt,
        Func<string, bool>? openWindow = null, CancellationToken cancellationToken = default, TimeSpan? pollInterval = null)
    {
        for (var round = 0; ; round++)
        {
            try
            {
                return attempt();
            }
            catch (ApprovalRequiredException ex) when (round < 3)
            {
                if (!await WaitLocalAsync(broker, agent, ex, openWindow, cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }
            }
            catch (TeamApprovalRequiredException ex) when (round < 3)
            {
                if (!await WaitTeamAsync(broker, ex, pollInterval ?? TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }
    }

    /// <summary>True once approved; false when there's no way to wait (no pop-up) or the wait timed out.</summary>
    private static async Task<bool> WaitLocalAsync(SecretBroker broker, string agent, ApprovalRequiredException ex,
        Func<string, bool>? openWindow, CancellationToken cancellationToken)
    {
        var config = ConfigStore.Load(broker.Paths);
        if (!config.ApprovalPopup)
        {
            return false;
        }

        var wait = TimeSpan.FromSeconds(Math.Clamp(config.ApprovalWaitSeconds, 5, 600));
        bool open;
        using (var vault = broker.OpenVault(writable: true))
        {
            open = vault.TryMarkPrompted(ex.RequestId, wait);
            vault.Save();
        }

        if (open && !(openWindow ?? ApprovalWindow.TryOpen)(ex.RequestId))
        {
            return false; // no desktop: fall back to "ask the user to run unspoken approve"
        }

        Terminal.Info($"unspoken: waiting up to {(int)wait.TotalSeconds}s for approval in the pop-up window (request {ex.RequestId})...");
        var deadline = DateTime.UtcNow + wait;
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            using var vault = broker.OpenVault(writable: false);
            var decision = vault.Evaluate(agent, ex.Secrets, ex.Scope).Decision;
            if (decision == AccessDecision.Allowed)
            {
                return true;
            }

            if (decision == AccessDecision.Denied || vault.FindRequest(ex.RequestId) is null)
            {
                throw new UnspokenException("The user denied the request. Don't retry; ask them what to do instead.", ExitCode.Denied);
            }
        }

        return false;
    }

    /// <summary>Team admins approve on their own devices; poll the shared folder until enough votes arrive.</summary>
    private static async Task<bool> WaitTeamAsync(SecretBroker broker, TeamApprovalRequiredException ex, TimeSpan pollInterval,
        CancellationToken cancellationToken)
    {
        var wait = TimeSpan.FromSeconds(Math.Clamp(ConfigStore.Load(broker.Paths).ApprovalWaitSeconds, 5, 600));
        Terminal.Info($"unspoken: waiting up to {(int)wait.TotalSeconds}s for team admins to approve request {ex.RequestId} (team '{ex.Team}')...");
        var deadline = DateTime.UtcNow + wait;
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(pollInterval, cancellationToken).ConfigureAwait(false);
            TeamApprovalState state;
            using (var vault = broker.OpenVault(writable: false))
            {
                state = TeamVault.ApprovalState(vault, ex.Team, ex.RequestId);
            }

            if (state == TeamApprovalState.Approved)
            {
                return true;
            }

            if (state == TeamApprovalState.Gone)
            {
                throw new UnspokenException("The team approval request was withdrawn or expired. Don't retry; ask the user what to do instead.",
                    ExitCode.Denied);
            }
        }

        return false;
    }
}

/// <summary>The approval pop-up: 'unspoken approve &lt;id&gt; --window-child' in its own window.</summary>
internal static class ApprovalWindow
{
    public static bool TryOpen(string requestId) => PrivateWindow.TryOpen(["approve", requestId, "--window-child"]);

    public static int Run(Context ctx, string id)
    {
        try
        {
            Console.Title = "Unspoken - approval request";
            AccessRequest request;
            using (var vault = ctx.OpenVault(writable: false))
            {
                request = vault.FindRequest(id) ?? throw new UnspokenException($"Request {id} is no longer pending.", ExitCode.NotFound);
            }

            var minutes = ConfigStore.Load(ctx.Paths).ApprovalMinutes;
            var duration = TimeSpan.FromMinutes(Math.Clamp(minutes, 1, 7 * 24 * 60));
            Terminal.Info("Unspoken - an AI agent is asking for a secret");
            Terminal.Info();
            Terminal.Info($"  Agent:    {request.Agent}");
            Terminal.Info($"  Secrets:  {string.Join(", ", request.Secrets)}");
            Terminal.Info($"  Command:  {ApprovalScope.Clean(request.Command ?? "-")}");
            var reviewable = !ApprovalScope.IsTooLongToReview(request.Command);
            Terminal.Info($"  Asked at: {request.Created.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)}");
            Terminal.Info();
            Terminal.Info(!reviewable
                ? $"  {PolicyCommands.TooLongToApprove}{Environment.NewLine}  [D] deny    [Esc] decide later"
                : request.Scope is null
                ? $"  [A] approve for {Duration.Format(duration)}    [D] deny    [Esc] decide later"
                : $"  [A] approve exactly this for {Duration.Format(duration)}    [E] approve every use of these secrets    [D] deny    [Esc] later");

            while (true)
            {
                var key = Console.ReadKey(intercept: true).Key;
                if (reviewable && (key == ConsoleKey.A || (key == ConsoleKey.E && request.Scope is not null)))
                {
                    var anyCommand = key == ConsoleKey.E;
                    using var vault = HumanGate.Open(ctx, $"Approving {string.Join(", ", request.Secrets)} for '{request.Agent}'" +
                                                          (anyCommand ? " (any command)" : ""), writable: true);
                    vault.Approve(id, duration, anyCommand);
                    vault.Save();
                    ctx.Audit.Record("approve", ok: true, secret: string.Join(",", request.Secrets),
                        detail: $"id={id} for={Duration.Format(duration)} via=popup{(anyCommand ? " any-command" : "")}", agent: request.Agent);
                    Terminal.Info("Approved. The agent continues automatically.");
                    Thread.Sleep(1500);
                    return 0;
                }

                if (key == ConsoleKey.D)
                {
                    using var vault = ctx.OpenVault(writable: true);
                    vault.Deny(id);
                    vault.Save();
                    ctx.Audit.Record("deny", ok: true, secret: string.Join(",", request.Secrets), detail: $"id={id} via=popup",
                        agent: request.Agent);
                    Terminal.Info("Denied.");
                    Thread.Sleep(1000);
                    return 0;
                }

                if (key == ConsoleKey.Escape)
                {
                    return 0;
                }
            }
        }
        catch (UnspokenException ex)
        {
            Terminal.Info($"unspoken: {ex.Message}");
            Terminal.Info("Press any key to close.");
            Console.ReadKey(intercept: true);
            return (int)ex.Code;
        }
    }
}
