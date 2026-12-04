using System.Diagnostics;
using System.Security.Cryptography;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// FIDO2 security keys on Linux and macOS via the libfido2 command-line tools (apt: fido2-tools, brew: libfido2).
/// All data goes through stdin/stdout; nothing touches the disk. UNTESTED on real hardware so far.
/// </summary>
internal static class Fido2Tools
{
    public static bool IsAvailable() =>
        !OperatingSystem.IsWindows() && OnPath("fido2-token") && OnPath("fido2-cred") && OnPath("fido2-assert");

    /// <summary>Registers an ES256 credential; returns (credentialId, SubjectPublicKeyInfo).</summary>
    public static (byte[] CredentialId, byte[] PublicKey) MakeCredential()
    {
        var device = FirstDevice();
        var clientDataHash = SHA256.HashData(RandomNumberGenerator.GetBytes(32));
        var input = $"{Convert.ToBase64String(clientDataHash)}\n{WebAuthnVerifier.RpId}\nunspoken\n{Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))}\n";

        Terminal.Info("Touch your security key...");
        var made = Run("fido2-cred", ["-M", device, "es256"], input);
        var verified = Run("fido2-cred", ["-V", "es256"], made).Split('\n', StringSplitOptions.TrimEntries);

        // fido2-cred -V prints the credential id (base64) followed by the public key (PEM).
        var credentialId = Convert.FromBase64String(verified[0]);
        using var ec = ECDsa.Create();
        ec.ImportFromPem(string.Join('\n', verified.Skip(1)));
        return (credentialId, ec.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Gets an assertion; returns (authenticatorData, signature).</summary>
    public static (byte[] AuthenticatorData, byte[] Signature) GetAssertion(byte[] credentialId, byte[] clientDataHash)
    {
        var device = FirstDevice();
        var input = $"{Convert.ToBase64String(clientDataHash)}\n{WebAuthnVerifier.RpId}\n{Convert.ToBase64String(credentialId)}\n";
        Terminal.Info("Touch your security key...");
        var lines = Run("fido2-assert", ["-G", "-p", device], input).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length < 4)
        {
            throw new UnspokenException("Unexpected output from fido2-assert.");
        }

        // Output: client data hash, rp id, authenticator data, signature.
        var authData = WebAuthnVerifier.UnwrapCborByteString(Convert.FromBase64String(lines[2]));
        return (authData, Convert.FromBase64String(lines[3]));
    }

    private static string FirstDevice()
    {
        var list = Run("fido2-token", ["-L"], "");
        var first = list.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        var colon = first?.IndexOf(": ", StringComparison.Ordinal) ?? -1;
        return colon > 0 ? first![..colon] : throw new UnspokenException("No security key found. Insert it and try again.", ExitCode.NotFound);
    }

    /// <summary>The tools run as the user (hardened mode: by the client), because the key is the user's device.</summary>
    private static string Run(string tool, string[] args, string stdin) => Host.Current.RunTool(tool, args, stdin);

    internal static string RunLocal(string tool, string[] args, string stdin)
    {
        var psi = new ProcessStartInfo(FindTool(tool) ?? tool)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = false, // PIN / touch prompts go straight to the user's terminal
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var p = Process.Start(psi) ?? throw new UnspokenException($"Could not start {tool}.");
        p.StandardInput.Write(stdin);
        p.StandardInput.Close();
        var output = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(TimeSpan.FromSeconds(120)))
        {
            p.Kill(entireProcessTree: true);
            throw new UnspokenException("Timed out waiting for the security key.");
        }

        return p.ExitCode == 0 ? output.Result : throw new UnspokenException($"{tool} failed (exit {p.ExitCode}).");
    }

    private static bool OnPath(string tool) => Host.Current.HasTool(tool);

    /// <summary>PATH, plus Homebrew's folders (apps started from the macOS Dock often lack them on PATH).</summary>
    internal static string? FindTool(string tool) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
        .Concat(OperatingSystem.IsMacOS() ? ["/opt/homebrew/bin", "/usr/local/bin"] : [])
        .Select(dir => Path.Combine(dir, tool))
        .FirstOrDefault(File.Exists);
}

/// <summary>Enrollment and verification for every human-proof method.</summary>
internal static class Presence
{
    public static IReadOnlyList<(string Method, string Title, bool Available)> Methods() =>
    [
        (HumanProofSettings.Password, "Master password (works everywhere)", true),
        (HumanProofSettings.Fido2, "Physical security key (FIDO2, e.g. YubiKey: touch, plus PIN if set)",
            WindowsWebAuthn.IsApiAvailable() || Fido2Tools.IsAvailable()),
    ];

    public static string Title(string method) => Methods().FirstOrDefault(m => m.Method == method).Title ?? method;

    /// <summary>Registers a new credential for <paramref name="method"/> and proves it works once.</summary>
    public static HumanProofSettings Enroll(string method)
    {
        if (method == HumanProofSettings.Password)
        {
            return new HumanProofSettings();
        }

        if (method is "windows-hello" or "hello" or "face")
        {
            throw new UnspokenException(
                "Windows Hello is not supported: Windows can't be told to exclude face recognition, which can pass without any " +
                "deliberate action. Use a physical security key (fido2) or the master password.",
                ExitCode.Usage);
        }

        var entry = Methods().FirstOrDefault(m => m.Method == method);
        if (entry.Method is null)
        {
            throw new UnspokenException("Unknown method. Use password or fido2.", ExitCode.Usage);
        }

        if (!entry.Available)
        {
            var hint = OperatingSystem.IsMacOS() ? " Install the tools: brew install libfido2"
                : OperatingSystem.IsLinux() ? " Install the tools: sudo apt install fido2-tools (or your distro's libfido2 package)"
                : "";
            throw new UnspokenException($"{entry.Title} is not available on this machine.{hint}", ExitCode.NotFound);
        }

        HumanProofSettings settings;
        if (OperatingSystem.IsWindows())
        {
            var json = WebAuthnVerifier.ClientDataJson("webauthn.create", RandomNumberGenerator.GetBytes(32));
            Terminal.Info("Registering your security key. In the Windows prompt choose 'Security key' (not a phone), then touch the key...");
            var (credentialId, authData) = WindowsWebAuthn.MakeCredential(json);
            var parsed = WebAuthnVerifier.ParseAuthenticatorData(authData);
            var (algorithm, publicKey) = WebAuthnVerifier.CoseToPublicKey(
                parsed.CosePublicKey ?? throw new UnspokenException("The authenticator returned no public key."));
            settings = new HumanProofSettings
            {
                Method = method, CredentialId = credentialId, PublicKey = publicKey, Algorithm = algorithm, Platform = "windows",
                Enrolled = DateTimeOffset.UtcNow,
            };
        }
        else
        {
            var (credentialId, publicKey) = Fido2Tools.MakeCredential();
            settings = new HumanProofSettings
            {
                Method = method, CredentialId = credentialId, PublicKey = publicKey, Algorithm = "ES256", Platform = UnspokenPaths.CurrentOs,
                Enrolled = DateTimeOffset.UtcNow,
            };
        }

        Terminal.Info("Registered. Now confirm once to make sure it works...");
        if (!Verify(settings, "Test"))
        {
            throw new UnspokenException("Verification after registration failed; keeping the previous method.");
        }

        return settings;
    }

    /// <summary>Runs a fresh challenge through the enrolled security key and verifies the signature.</summary>
    public static bool Verify(HumanProofSettings settings, string action)
    {
        if (settings.Method != HumanProofSettings.Fido2 || settings.CredentialId is null || settings.PublicKey is null
            || settings.Algorithm is null)
        {
            return false;
        }

        // Windows uses webauthn.dll; Linux and macOS use the same libfido2 tools, so a key enrolled on one works on the other.
        if ((settings.Platform == "windows") != OperatingSystem.IsWindows())
        {
            throw new UnspokenException($"The enrolled {Title(settings.Method)} was registered on {settings.Platform}.");
        }

        var json = WebAuthnVerifier.ClientDataJson("webauthn.get", RandomNumberGenerator.GetBytes(32));
        var clientDataHash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(json));
        Terminal.Info($"{action}: touch your security key...");

        var (authData, signature) = OperatingSystem.IsWindows()
            ? WindowsWebAuthn.GetAssertion(settings.CredentialId, json)
            : Fido2Tools.GetAssertion(settings.CredentialId, clientDataHash);

        return WebAuthnVerifier.VerifyAssertion(settings.Algorithm, settings.PublicKey, authData, clientDataHash, signature,
            requireUserVerification: false);
    }
}
