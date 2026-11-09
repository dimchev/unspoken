using System.Security.Cryptography;
using System.Text;
using Unspoken.Cli;
using Unspoken.Core;

namespace Unspoken.Tests;

/// <summary>A software "authenticator" that produces real WebAuthn structures, to test the verifier end to end.</summary>
internal sealed class FakeAuthenticator : IDisposable
{
    private readonly ECDsa? _ec;
    private readonly RSA? _rsa;

    public FakeAuthenticator(bool rsa)
    {
        if (rsa)
        {
            _rsa = RSA.Create(2048);
        }
        else
        {
            _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }
    }

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(32);

    public byte[] Cose()
    {
        if (_ec is not null)
        {
            var p = _ec.ExportParameters(false);
            // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
            return [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, .. p.Q.X!, 0x22, 0x58, 0x20, .. p.Q.Y!];
        }

        var r = _rsa!.ExportParameters(false);
        // {1: 3, 3: -257, -1: n, -2: e}
        return [0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, (byte)(r.Modulus!.Length >> 8), (byte)r.Modulus.Length, .. r.Modulus,
            0x21, 0x43, .. r.Exponent!];
    }

    public byte[] RegistrationAuthData() =>
        [.. RpIdHash(), 0x45, 0, 0, 0, 0, .. new byte[16], (byte)(CredentialId.Length >> 8), (byte)CredentialId.Length, .. CredentialId, .. Cose()];

    public (byte[] AuthData, byte[] Signature) Assert(byte[] clientDataHash, byte flags = 0x05, string rpId = WebAuthnVerifier.RpId)
    {
        byte[] authData = [.. SHA256.HashData(Encoding.UTF8.GetBytes(rpId)), flags, 0, 0, 0, 7];
        byte[] signed = [.. authData, .. clientDataHash];
        var signature = _ec is not null
            ? _ec.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
            : _rsa!.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return (authData, signature);
    }

    public void Dispose()
    {
        _ec?.Dispose();
        _rsa?.Dispose();
    }

    private static byte[] RpIdHash() => SHA256.HashData(Encoding.UTF8.GetBytes(WebAuthnVerifier.RpId));
}

public class WebAuthnTests
{
    private static readonly byte[] ClientDataHash =
        SHA256.HashData(Encoding.UTF8.GetBytes(WebAuthnVerifier.ClientDataJson("webauthn.get", new byte[32])));

    [Theory]
    [InlineData(false, "ES256")]
    [InlineData(true, "RS256")]
    public void Registration_then_assertion_verifies(bool rsa, string expectedAlg)
    {
        using var authenticator = new FakeAuthenticator(rsa);

        var parsed = WebAuthnVerifier.ParseAuthenticatorData(authenticator.RegistrationAuthData());
        Assert.Equal(authenticator.CredentialId, parsed.CredentialId);
        var (alg, publicKey) = WebAuthnVerifier.CoseToPublicKey(parsed.CosePublicKey!);
        Assert.Equal(expectedAlg, alg);

        var (authData, signature) = authenticator.Assert(ClientDataHash);
        Assert.True(WebAuthnVerifier.VerifyAssertion(alg, publicKey, authData, ClientDataHash, signature, requireUserVerification: true));
    }

    [Fact]
    public void Rejects_wrong_challenge_wrong_key_wrong_rp_and_missing_flags()
    {
        using var real = new FakeAuthenticator(rsa: false);
        using var impostor = new FakeAuthenticator(rsa: false);
        var (alg, publicKey) = WebAuthnVerifier.CoseToPublicKey(
            WebAuthnVerifier.ParseAuthenticatorData(real.RegistrationAuthData()).CosePublicKey!);

        var (authData, signature) = real.Assert(ClientDataHash);
        var otherHash = SHA256.HashData("replayed"u8.ToArray());
        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, authData, otherHash, signature, false));

        var forged = impostor.Assert(ClientDataHash); // an agent's own software key
        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, forged.AuthData, ClientDataHash, forged.Signature, false));

        var wrongRp = real.Assert(ClientDataHash, rpId: "evil.example");
        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, wrongRp.AuthData, ClientDataHash, wrongRp.Signature, false));

        var notPresent = real.Assert(ClientDataHash, flags: 0x00);
        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, notPresent.AuthData, ClientDataHash, notPresent.Signature, false));

        var presentNotVerified = real.Assert(ClientDataHash, flags: 0x01);
        Assert.True(WebAuthnVerifier.VerifyAssertion(alg, publicKey, presentNotVerified.AuthData, ClientDataHash, presentNotVerified.Signature, false));
        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, presentNotVerified.AuthData, ClientDataHash, presentNotVerified.Signature, true));
    }

    [Fact]
    public void Garbage_input_never_throws_from_verify()
    {
        using var authenticator = new FakeAuthenticator(rsa: false);
        var (alg, publicKey) = WebAuthnVerifier.CoseToPublicKey(
            WebAuthnVerifier.ParseAuthenticatorData(authenticator.RegistrationAuthData()).CosePublicKey!);

        Assert.False(WebAuthnVerifier.VerifyAssertion(alg, publicKey, [1, 2, 3], ClientDataHash, [4, 5], false));
        Assert.False(WebAuthnVerifier.VerifyAssertion("HS256", publicKey, new byte[37], ClientDataHash, [], false));
    }

    [Fact]
    public void Libfido2_cbor_wrapped_auth_data_is_unwrapped()
    {
        byte[] inner = [.. new byte[37]];
        byte[] wrapped = [0x58, 37, .. inner];

        Assert.Equal(inner, WebAuthnVerifier.UnwrapCborByteString(wrapped));
        Assert.Equal(inner, WebAuthnVerifier.UnwrapCborByteString(inner));
    }

    [Fact]
    public void Human_proof_settings_are_stored_encrypted()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        var marker = RandomNumberGenerator.GetBytes(24);
        using (var vault = SecretVault.Open(home.Paths, dek, writable: true))
        {
            vault.SetHumanProof(new HumanProofSettings
            {
                Method = HumanProofSettings.Fido2, CredentialId = marker, PublicKey = [1], Algorithm = "ES256", Platform = "windows",
            });
            vault.Save();
        }

        Assert.DoesNotContain(Convert.ToBase64String(marker), File.ReadAllText(home.Paths.VaultFile), StringComparison.Ordinal);
        using var reopened = SecretVault.Open(home.Paths, dek, writable: false);
        Assert.Equal(HumanProofSettings.Fido2, reopened.HumanProof.Method);
        Assert.Equal(marker, reopened.HumanProof.CredentialId);
    }

    [Fact]
    public void Windows_webauthn_api_is_reachable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // Proves the native imports bind (no UI is shown).
        Assert.True(WindowsWebAuthn.ApiVersion() >= 1);
    }

    [Theory]
    [InlineData("windows-hello")]
    [InlineData("face")]
    public void Face_capable_methods_are_refused(string method)
    {
        var ex = Assert.Throws<UnspokenException>(() => Presence.Enroll(method));
        Assert.Contains("face recognition", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Presence.Methods(), m => m.Method.Contains("hello", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Only_fido2_settings_are_ever_verified()
    {
        // A vault carrying a legacy/unknown method must fall back to the password, never "pass".
        Assert.False(Presence.Verify(new HumanProofSettings { Method = "windows-hello", CredentialId = [1], PublicKey = [1], Algorithm = "ES256" }, "x"));
    }
}

public class ApprovalFlowTests
{
    private static SecretBroker Setup(TestHome home, bool popup)
    {
        var broker = BrokerFactory.Unlocked(home, ("prod-db", "prod-password-1", ["prod"], true));
        ConfigStore.Save(home.Paths, new UnspokenConfig { ApprovalPopup = popup, ApprovalWaitSeconds = 15 });
        return broker;
    }

    [Fact]
    public async Task Agent_call_waits_for_the_popup_and_continues_when_approved()
    {
        using var home = new TestHome();
        var broker = Setup(home, popup: true);
        var opened = 0;

        bool HumanApprovesInPopup(string id)
        {
            opened++;
            _ = Task.Run(async () =>
            {
                await Task.Delay(1500);
                BrokerFactory.WithVault(broker, v => v.Approve(id, TimeSpan.FromMinutes(5)));
            });
            return true;
        }

        var run = await ApprovalFlow.PrepareAsync(broker, "copilot", [new("PG", "prod-db")], [], "psql", HumanApprovesInPopup);

        Assert.Equal("prod-password-1", run.Environment["PG"]);
        Assert.Equal(1, opened);
    }

    [Fact]
    public async Task Denied_in_popup_stops_the_agent()
    {
        using var home = new TestHome();
        var broker = Setup(home, popup: true);

        bool HumanDenies(string id)
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(1500);
                BrokerFactory.WithVault(broker, v => v.Deny(id));
            });
            return true;
        }

        var ex = await Assert.ThrowsAsync<UnspokenException>(() =>
            ApprovalFlow.PrepareAsync(broker, "copilot", [new("PG", "prod-db")], [], "psql", HumanDenies));
        Assert.Equal(ExitCode.Denied, ex.Code);
    }

    [Fact]
    public async Task Without_popup_the_agent_is_told_what_to_ask_the_user()
    {
        using var home = new TestHome();
        var broker = Setup(home, popup: false);

        var ex = await Assert.ThrowsAsync<ApprovalRequiredException>(() =>
            ApprovalFlow.PrepareAsync(broker, "copilot", [new("PG", "prod-db")], [], "psql", _ => throw new InvalidOperationException()));
        Assert.Contains($"unspoken approve {ex.RequestId}", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_desktop_falls_back_to_manual_approval()
    {
        using var home = new TestHome();
        var broker = Setup(home, popup: true);

        await Assert.ThrowsAsync<ApprovalRequiredException>(() =>
            ApprovalFlow.PrepareAsync(broker, "copilot", [new("PG", "prod-db")], [], "psql", _ => false));
    }
}
