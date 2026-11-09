using System.Globalization;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// When an agent needs approval: open a separate approval window (which the agent can't read or type into),
/// let the agent's call wait, and continue automatically once the human approves.
/// </summary>
internal static class ApprovalFlow
{
    public static Task<PreparedRun> PrepareAsync(SecretBroker broker, string agent, IReadOnlyList<EnvBinding> bindings,
        IReadOnlyList<string> tags, string command, Func<string, bool>? openWindow = null, CancellationToken cancellationToken = default) =>
        WithApprovalAsync(broker, agent, () => broker.PrepareRun(agent, bindings, tags, command), openWindow, cancellationToken);

    /// <summary>Runs <paramref name="attempt"/>; if it needs approval, shows the pop-up, waits, and retries once approved.</summary>
    public static async Task<T> WithApprovalAsync<T>(SecretBroker broker, string agent, Func<T> attempt,
        Func<string, bool>? openWindow = null, CancellationToken cancellationToken = default)
    {
        try
        {
            return attempt();
        }
        catch (ApprovalRequiredException ex)
        {
            var config = ConfigStore.Load(broker.Paths);
            if (!config.ApprovalPopup)
            {
                throw;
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
                throw; // no desktop: fall back to "ask the user to run unspoken approve"
            }

            Terminal.Info($"unspoken: waiting up to {(int)wait.TotalSeconds}s for approval in the pop-up window (request {ex.RequestId})...");
            var deadline = DateTime.UtcNow + wait;
            while (DateTime.UtcNow < deadline)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                using var vault = broker.OpenVault(writable: false);
                var decision = vault.Evaluate(agent, ex.Secrets).Decision;
                if (decision == AccessDecision.Allowed)
                {
                    break;
                }

                if (decision == AccessDecision.Denied || vault.FindRequest(ex.RequestId) is null)
                {
                    throw new UnspokenException("The user denied the request. Don't retry; ask them what to do instead.", ExitCode.Denied);
                }
            }

            // Approved (or timed out, in which case this throws the original "ask the user" error again).
            return attempt();
        }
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
            Terminal.Info($"  Command:  {request.Command ?? "-"}");
            Terminal.Info($"  Asked at: {request.Created.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)}");
            Terminal.Info();
            Terminal.Info($"  [A] approve for {Duration.Format(duration)}    [D] deny    [Esc] decide later");

            while (true)
            {
                var key = Console.ReadKey(intercept: true).Key;
                if (key == ConsoleKey.A)
                {
                    using var vault = HumanGate.Open(ctx, $"Approving {string.Join(", ", request.Secrets)} for '{request.Agent}'", writable: true);
                    vault.Approve(id, duration);
                    vault.Save();
                    ctx.Audit.Record("approve", ok: true, secret: string.Join(",", request.Secrets),
                        detail: $"id={id} for={Duration.Format(duration)} via=popup", agent: request.Agent);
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
