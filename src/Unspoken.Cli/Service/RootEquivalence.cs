using System.Diagnostics;
using System.Globalization;

namespace Unspoken.Cli.Service;

/// <summary>
/// Hardened mode keeps vaults away from agents by running them under another OS account. That only works if the user
/// (and so every agent running as them) can't become root without a password. This finds the common ways they can.
/// </summary>
internal static class RootEquivalence
{
    /// <summary>Groups whose members get root without a password: containers/VMs that mount the host, or the raw disk.</summary>
    public static readonly string[] Groups = ["docker", "lxd", "incus-admin", "libvirt", "disk"];

    public static string[] RiskyGroups(IEnumerable<string> groups) =>
        groups.Where(g => Groups.Contains(g, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToArray();

    /// <summary>Reasons from 'sudo -l -U user' output (root only): NOPASSWD rules.</summary>
    public static string[] SudoRisks(string sudoListOutput)
    {
        var rules = sudoListOutput.Split('\n').Select(l => l.Trim()).Where(l => l.Contains("NOPASSWD:", StringComparison.Ordinal)).ToList();
        if (rules.Count == 0)
        {
            return [];
        }

        return rules.Any(r => r.EndsWith("NOPASSWD: ALL", StringComparison.Ordinal) || r.Contains("NOPASSWD: ALL,", StringComparison.Ordinal))
            ? ["passwordless sudo (NOPASSWD: ALL)"]
            : [$"passwordless sudo for some commands ({string.Join("; ", rules)}); many programs can start a root shell"];
    }

    /// <summary>
    /// The reasons a user is effectively root without a password: risky groups, and NOPASSWD sudo rules from
    /// <paramref name="sudoList"/> ('sudo -n -l' as the user, or 'sudo -l -U user' as root; null = none or unknown).
    /// </summary>
    public static string[] Find(string user, string? sudoList)
    {
        var reasons = new List<string>();
        if (Run("id", "-Gn", user) is { } groups)
        {
            reasons.AddRange(RiskyGroups(groups.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Select(g => $"{g} group"));
        }

        if (sudoList is not null)
        {
            reasons.AddRange(SudoRisks(sudoList));
        }

        return [.. reasons];
    }

    /// <summary>As root (install): reads the user's sudo rules directly.</summary>
    public static string[] FindAsRoot(string user) => Find(user, Run("sudo", "-n", "-l", "-U", user));

    /// <summary>For the service worker: the connected user (kernel-reported uid) and reasons; sudo rules come from their client.</summary>
    public static (string User, string[] Reasons)? ForServicePeer()
    {
        if (!uint.TryParse(Environment.GetEnvironmentVariable("UNSPOKEN_SERVICE_PEER_UID"), NumberStyles.None, CultureInfo.InvariantCulture, out var uid)
            || Migration.LookUp(uid.ToString(CultureInfo.InvariantCulture)) is not { } account)
        {
            return null;
        }

        return (account.Name, Find(account.Name, Host.Current.ListSudoRules()));
    }

    public static string Short(string[] reasons) => string.Join(", ", reasons);

    public static string Explain(string user, string[] reasons) =>
        $"Hardened mode does NOT protect '{user}': {Short(reasons)}. That lets '{user}', and every agent running as " +
        $"'{user}', become root without a password (for example a container that mounts the host disk) and read the " +
        "service's vaults and sessions. Fix one of:\n" +
        $"  - leave the group(s): sudo gpasswd -d {user} <group>   (then log in again; use 'sudo docker ...' when needed)\n" +
        "  - use rootless Docker / Podman instead of the docker group\n" +
        "  - remove NOPASSWD sudo rules for this user\n" +
        "  - or run your AI agents as a separate OS user that has none of these";

    internal static string? Run(string file, params string[] args)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        try
        {
            using var p = Process.Start(psi);
            if (p is null)
            {
                return null;
            }

            _ = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(5000);
            return p.HasExited && p.ExitCode == 0 ? output : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}
