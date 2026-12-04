using System.Reflection;
using System.Security.Cryptography;
using Unspoken.Core;
using Unspoken.Sources;

namespace Unspoken.Cli;

internal sealed class Context(UnspokenPaths paths)
{
    public UnspokenPaths Paths { get; } = paths;
    public SessionStore Session { get; } = new(paths);
    public AuditLog Audit { get; } = new(paths);
    public SecretBroker Broker => _broker ??= new SecretBroker(Paths, Session, Audit)
    {
        SourceFactory = ExternalSources.Factory,
        MinterFactory = DynamicMinters.Factory,
        Attestor = new ProcessAttestor(),
    };
    private SecretBroker? _broker;

    public void RequireVault() => Broker.RequireVault();

    public SecretVault OpenVault(bool writable) => Broker.OpenVault(writable);
}

/// <summary>
/// Proves a human is present: an interactive console AND the master password, which agents never know.
/// Required for anything that loosens security (approvals, policies, overwrites, deletes, reveals).
/// </summary>
internal static class HumanGate
{
    public static SecretVault Open(Context ctx, string action, bool writable)
    {
        var dek = Require(ctx, action);
        try
        {
            return SecretVault.Open(ctx.Paths, dek, writable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>Returns the vault data key. Caller must zero it.</summary>
    public static byte[] Require(Context ctx, string action)
    {
        ctx.RequireVault();
        Terminal.RequireInteractive(action);

        // A security key proves presence while the vault is unlocked; the session supplies the key.
        if (ctx.Session.TryLoad(out _) is { } sessionKey)
        {
            HumanProofSettings proof;
            using (var vault = SecretVault.Open(ctx.Paths, sessionKey, writable: false))
            {
                proof = vault.HumanProof;
            }

            if (proof.Method == HumanProofSettings.Fido2)
            {
                try
                {
                    if (Presence.Verify(proof, action))
                    {
                        ctx.Audit.Record("human-gate", ok: true, detail: $"{action} via {proof.Method}");
                        return sessionKey;
                    }

                    Terminal.Warn("Verification failed.");
                }
                catch (UnspokenException ex)
                {
                    Terminal.Warn(ex.Message);
                }

                ctx.Audit.Record("human-gate", ok: false, detail: $"{action} via {proof.Method}");
                Terminal.Info("Falling back to the master password.");
            }

            CryptographicOperations.ZeroMemory(sessionKey);
        }

        Terminal.Info($"{action} needs your master password (agents never know it).");
        var password = Terminal.ReadSecret("Master password: ");
        try
        {
            return SecretVault.UnwrapKey(ctx.Paths, password);
        }
        catch (UnspokenException)
        {
            ctx.Audit.Record("human-gate", ok: false, detail: action);
            Thread.Sleep(1000);
            throw;
        }
        finally
        {
            Array.Clear(password);
        }
    }
}

internal static class App
{
    public static string Version { get; } =
        (typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];

    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                return Help.Print();
            }

            var rest = args[1..];
            var command = args[0].ToLowerInvariant();
            switch (command)
            {
                case "help" or "--help" or "-h":
                    return Help.Print();
                case "version" or "--version" or "-v":
                    Console.WriteLine($"unspoken {App.Version}");
                    return 0;
                case "guide":
                    Console.Write(Help.AgentGuide);
                    return 0;
                case "__clipclear":
                    return Clipboard.ClearLater(rest);
                case "__serve":
                    return await Service.Worker.RunAsync().ConfigureAwait(false);
                case "service":
                    return await Service.ServiceCommands.RunAsync(rest).ConfigureAwait(false);
            }

            // Hardened mode: the vault lives in the Unspoken service; this process only relays.
            if (!Host.Current.IsRemote && !Service.HardenedClient.RunsLocally(args) && Service.ServiceSettings.Installed() is { } hardened)
            {
                return Service.HardenedClient.Run(hardened, args);
            }

            var ctx = new Context(UnspokenPaths.Resolve());
            TeamStores.Remote ??= HubClient.Open;
            return command switch
            {
                "setup" or "init" => Wizard.Run(ctx, rest),
                "unlock" => Commands.Unlock(ctx, rest),
                "lock" => Commands.Lock(ctx, rest),
                "status" => Commands.Status(ctx, rest),
                "set" => Commands.Set(ctx, rest),
                "import" => Commands.Import(ctx, rest),
                "list" or "ls" => Commands.List(ctx, rest),
                "rm" or "remove" or "delete" => Commands.Remove(ctx, rest),
                "run" or "exec" => await Commands.RunAsync(ctx, rest).ConfigureAwait(false),
                "audit" => Commands.Audit(ctx, rest),
                "passwd" => Commands.Passwd(ctx, rest),
                "peek" => Peek.Run(ctx, rest),
                "check" => Peek.Check(ctx, rest),
                "protect" => PolicyCommands.Protect(ctx, rest, sensitive: true),
                "unprotect" => PolicyCommands.Protect(ctx, rest, sensitive: false),
                "policy" => PolicyCommands.Policy(ctx, rest),
                "requests" => PolicyCommands.Requests(ctx, rest),
                "approve" => PolicyCommands.Approve(ctx, rest),
                "deny" => PolicyCommands.Deny(ctx, rest),
                "mcp" => await McpCommand.RunAsync(ctx, rest).ConfigureAwait(false),
                "gateway" => await GatewayCommands.RunAsync(ctx, rest).ConfigureAwait(false),
                "config" => ConfigCommand.Run(ctx, rest),
                "source" or "sources" => SourceCommands.Source(ctx, rest),
                "link" => SourceCommands.Link(ctx, rest),
                "team" or "teams" => TeamCommands.Run(ctx, rest),
                "hub" => await HubCommands.RunAsync(ctx, rest).ConfigureAwait(false),
                "dynamic" => DynamicCommands.Run(ctx, rest),
                "leases" => DynamicCommands.Leases(ctx, rest),
                "http" => await HttpCommands.HttpAsync(ctx, rest).ConfigureAwait(false),
                "allow-host" => HttpCommands.AllowHost(ctx, rest),
                "deny-host" => HttpCommands.DenyHost(ctx, rest),
                "verify" => ConfigCommand.TestProof(ctx),
                "get" or "show" or "reveal" or "cat" or "print" or "export" => throw new UnspokenException(
                    "Unspoken never prints secret values. Agents: use the MCP tool unspoken_run, or 'unspoken run -e ENV=name -- <command>'. " +
                    "Humans: 'unspoken peek <name>' opens a private window.",
                    ExitCode.Usage),
                _ => throw new UnspokenException($"Unknown command '{args[0]}'. Run 'unspoken help'.", ExitCode.Usage),
            };
        }
        catch (UnspokenException ex)
        {
            Console.Error.WriteLine($"unspoken: {ex.Message}");
            return (int)ex.Code;
        }
    }
}
