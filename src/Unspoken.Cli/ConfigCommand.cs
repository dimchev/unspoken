using System.Security.Cryptography;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// 'unspoken config': every setting in one place. Plain settings live in config.json; the human-proof method
/// and its enrolled key live inside the encrypted vault (so an agent can't swap in its own key).
/// </summary>
internal static class ConfigCommand
{
    public static int Run(Context ctx, string[] rest)
    {
        var sub = rest.Length > 0 ? rest[0].ToLowerInvariant() : "show";
        return sub switch
        {
            "show" or "list" => Show(ctx),
            "set" when rest.Length == 3 => Set(ctx, rest[1].ToLowerInvariant(), rest[2]),
            "test" when rest.Length == 2 && rest[1] == "human-proof" => TestProof(ctx),
            _ => throw new UnspokenException(Usage, ExitCode.Usage),
        };
    }

    public static int TestProof(Context ctx)
    {
        var dek = HumanGate.Require(ctx, "Testing your human proof");
        CryptographicOperations.ZeroMemory(dek);
        Terminal.Info("Verified.");
        return 0;
    }

    private static int Show(Context ctx)
    {
        var c = ConfigStore.Load(ctx.Paths);
        Console.WriteLine($"session            {Duration.Format(TimeSpan.FromMinutes(c.SessionMinutes))}");
        Console.WriteLine($"approval-popup     {(c.ApprovalPopup ? "on" : "off")}");
        Console.WriteLine($"approval-wait      {Duration.Format(TimeSpan.FromSeconds(c.ApprovalWaitSeconds))}");
        Console.WriteLine($"approval-duration  {Duration.Format(TimeSpan.FromMinutes(c.ApprovalMinutes))}");

        string proof;
        string scope;
        string sandbox;
        try
        {
            using var vault = ctx.OpenVault(writable: false);
            proof = vault.HumanProof.Method;
            scope = vault.ApprovalScope;
            sandbox = vault.Sandbox;
        }
        catch (UnspokenException)
        {
            proof = scope = sandbox = "(unlock to see)";
        }

        Console.WriteLine($"approval-scope     {scope}");
        Console.WriteLine($"sandbox            {sandbox}");
        Console.WriteLine($"human-proof        {proof}");
        Console.WriteLine();
        Console.WriteLine("Human-proof methods on this machine:");
        foreach (var (method, title, available) in Presence.Methods())
        {
            Console.WriteLine($"  {method,-14} {title}{(available ? "" : "  (not available here)")}");
        }

        Terminal.Info("Change with: unspoken config set <key> <value>");
        return 0;
    }

    private static int Set(Context ctx, string key, string value)
    {
        if (key == "human-proof")
        {
            return SetHumanProof(ctx, value.ToLowerInvariant());
        }

        if (key == "approval-scope")
        {
            var scope = value.ToLowerInvariant();
            using var vault = scope == ApprovalScope.Secret
                ? HumanGate.Open(ctx, "Letting approvals cover any use of a secret (not just the approved command)", writable: true)
                : ctx.OpenVault(writable: true);
            vault.ApprovalScope = scope;
            vault.RevokeGrants(); // existing approvals were given under the old rule
            vault.Save();
            ctx.Audit.Record("config", ok: true, detail: $"approval-scope={scope}");
            Terminal.Info(scope == ApprovalScope.Command
                ? "Approvals now cover only the exact command (program, arguments, folder) or HTTP request."
                : "Approvals now cover any use of the approved secrets until they expire.");
            return 0;
        }

        if (key == "sandbox")
        {
            var mode = Sandbox.Parse(value);
            SandboxMode current;
            using (var check = ctx.OpenVault(writable: false))
            {
                current = Sandbox.Parse(check.Sandbox);
            }

            using var vault = mode < current
                ? HumanGate.Open(ctx, $"Loosening the sandbox for commands that hold secrets to '{Sandbox.Name(mode)}'", writable: true)
                : ctx.OpenVault(writable: true);
            vault.Sandbox = Sandbox.Name(mode);
            vault.Save();
            ctx.Audit.Record("config", ok: true, detail: $"sandbox={Sandbox.Name(mode)}");
            Terminal.Info(mode switch
            {
                SandboxMode.Proxy => "Commands holding secrets may only reach the hosts those secrets are bound to (HTTPS via a local proxy).",
                SandboxMode.Offline => "Commands holding secrets run without any network access.",
                _ => "Commands holding secrets may connect anywhere.",
            });
            return 0;
        }

        var c = ConfigStore.Load(ctx.Paths);
        switch (key)
        {
            case "session":
                var sessionMinutes = (int)Math.Max(1, Duration.Parse(value).TotalMinutes);
                RequireHumanToLengthen(ctx, sessionMinutes > c.SessionMinutes, "Making unlocked sessions last longer");
                c.SessionMinutes = sessionMinutes;
                break;
            case "approval-popup":
                c.ApprovalPopup = value.ToLowerInvariant() switch
                {
                    "on" or "yes" or "true" => true,
                    "off" or "no" or "false" => false,
                    _ => throw new UnspokenException("Use on or off.", ExitCode.Usage),
                };
                break;
            case "approval-wait":
                c.ApprovalWaitSeconds = (int)Math.Clamp(Duration.Parse(value).TotalSeconds, 5, 600);
                break;
            case "approval-duration":
                var approvalMinutes = (int)Math.Max(1, Duration.Parse(value).TotalMinutes);
                RequireHumanToLengthen(ctx, approvalMinutes > c.ApprovalMinutes, "Making approvals last longer by default");
                c.ApprovalMinutes = approvalMinutes;
                break;
            default:
                throw new UnspokenException(Usage, ExitCode.Usage);
        }

        ConfigStore.Save(ctx.Paths, c);
        if (SecretVault.Exists(ctx.Paths))
        {
            ctx.Audit.Record("config", ok: true, detail: $"{key}={value}");
        }

        Terminal.Info($"Saved {key} = {value}.");
        return 0;
    }

    /// <summary>Shortening is always fine; lengthening exposure needs the human (like loosening the sandbox).</summary>
    private static void RequireHumanToLengthen(Context ctx, bool longer, string action)
    {
        if (longer && SecretVault.Exists(ctx.Paths))
        {
            CryptographicOperations.ZeroMemory(HumanGate.Require(ctx, action));
        }
    }

    private static int SetHumanProof(Context ctx, string method)
    {
        if (!Presence.Methods().Any(m => m.Method == method))
        {
            Presence.Enroll(method); // throws the specific reason (e.g. no face recognition) without touching the vault
        }

        // Prove you're human with the CURRENT method first, then enroll the new one (outside the vault lock).
        var dek = HumanGate.Require(ctx, "Changing how you prove you're human");
        try
        {
            var settings = Presence.Enroll(method);
            using var vault = SecretVault.Open(ctx.Paths, dek, writable: true);
            vault.SetHumanProof(settings);
            vault.Save();
            ctx.Audit.Record("human-proof", ok: true, detail: method);
            Terminal.Info($"Human proof is now: {Presence.Title(method)}. The master password always works as a fallback.");
            return 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private const string Usage = """
        Usage:
          unspoken config                                  Show settings and available human-proof methods
          unspoken config set session 8h                   Default unlock duration
          unspoken config set approval-popup on|off        Pop up an approval window when an agent needs approval
          unspoken config set approval-wait 90s            How long the agent's call waits for that window
          unspoken config set approval-duration 15m        How long an approval lasts
          unspoken config set approval-scope command|secret   What an approval covers: the exact command, or any use [secret: human proof]
          unspoken config set sandbox proxy|offline|none   Where commands holding secrets may connect: bound hosts only (default),
                                                           nowhere, or anywhere [loosening: human proof]
          unspoken config set human-proof password|fido2   fido2 = physical security key (USB/NFC/BLE)
          unspoken config test human-proof                 Try your human proof now
        """;
}
