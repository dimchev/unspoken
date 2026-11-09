using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Unspoken.Core;

namespace Unspoken.Cli;

/// <summary>
/// Windows WebAuthn API (webauthn.dll, Windows 10 1903+) for FIDO2 security keys. Restricted to physical keys:
/// Windows Hello and phones are refused because they may use face recognition. Struct layouts follow webauthn.h.
/// </summary>
internal static unsafe partial class WindowsWebAuthn
{
    private const uint AttachmentCrossPlatform = 2;
    private const uint UvPreferred = 2;
    private const uint AttestationNone = 1;
    private const int Es256 = -7;
    private const int Rs256 = -257;
    private const uint TimeoutMs = 120_000;
    private const int UserCancelled = unchecked((int)0x800704C7);
    private const int NteUserCancelled = unchecked((int)0x80090036);

    // WEBAUTHN_CTAP_TRANSPORT_*: only physical keys are accepted. Hybrid = a phone (may use Face ID),
    // Internal = Windows Hello on this PC (may use face recognition).
    private const uint TransportUsb = 0x1;
    private const uint TransportNfc = 0x2;
    private const uint TransportBle = 0x4;
    private const uint PhysicalKeyTransports = TransportUsb | TransportNfc | TransportBle;

    public static bool IsApiAvailable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            return WebAuthNGetApiVersionNumber() >= 1;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    public static uint ApiVersion() => IsApiAvailable() ? WebAuthNGetApiVersionNumber() : 0;

    /// <summary>Registers a credential on a physical security key; returns (credentialId, authenticatorData).</summary>
    public static (byte[] CredentialId, byte[] AuthenticatorData) MakeCredential(string clientDataJson)
    {
        var strings = new List<nint>();
        nint Str(string s)
        {
            var p = Marshal.StringToHGlobalUni(s);
            strings.Add(p);
            return p;
        }

        var userId = RandomNumberGenerator.GetBytes(16);
        var json = Encoding.UTF8.GetBytes(clientDataJson);
        try
        {
            fixed (byte* pUserId = userId)
            fixed (byte* pJson = json)
            {
                var rp = new RpEntity { Version = 1, Id = Str(WebAuthnVerifier.RpId), Name = Str("Unspoken") };
                var user = new UserEntity
                {
                    Version = 1, CbId = (uint)userId.Length, PbId = (nint)pUserId,
                    Name = Str("unspoken"), DisplayName = Str($"Unspoken vault ({Environment.MachineName})"),
                };
                var publicKey = Str("public-key");
                var algs = stackalloc CoseParam[2];
                algs[0] = new CoseParam { Version = 1, CredentialType = publicKey, Alg = Es256 };
                algs[1] = new CoseParam { Version = 1, CredentialType = publicKey, Alg = Rs256 };
                var parameters = new CoseParams { Count = 2, Params = (nint)algs };
                var clientData = new ClientData { Version = 1, CbJson = (uint)json.Length, PbJson = (nint)pJson, HashAlgId = Str("SHA-256") };
                var options = new MakeCredentialOptions
                {
                    Version = 1,
                    TimeoutMs = TimeoutMs,
                    Attachment = AttachmentCrossPlatform,
                    UserVerification = UvPreferred,
                    Attestation = AttestationNone,
                };

                nint result;
                var hr = WebAuthNAuthenticatorMakeCredential(Window(), &rp, &user, &parameters, &clientData, &options, &result);
                Check(hr);
                try
                {
                    var att = (CredentialAttestation*)result;

                    // dwUsedTransport exists from struct version 3 (Windows 10 2004+). Refuse anything but a physical key.
                    if (att->Version >= 3 && (att->UsedTransport & ~PhysicalKeyTransports) != 0)
                    {
                        throw new UnspokenException(
                            "Only a physical security key (USB, NFC or Bluetooth) is accepted, not a phone or this PC's Windows Hello " +
                            "(both may use face recognition).");
                    }

                    if (att->Version < 3)
                    {
                        Terminal.Warn("This Windows version can't report which authenticator was used; make sure you used a physical key.");
                    }

                    return (Copy(att->PbCredentialId, att->CbCredentialId), Copy(att->PbAuthData, att->CbAuthData));
                }
                finally
                {
                    WebAuthNFreeCredentialAttestation(result);
                }
            }
        }
        finally
        {
            strings.ForEach(Marshal.FreeHGlobal);
        }
    }

    /// <summary>Gets an assertion for the enrolled key credential; returns (authenticatorData, signature).</summary>
    public static (byte[] AuthenticatorData, byte[] Signature) GetAssertion(byte[] credentialId, string clientDataJson)
    {
        var rpId = Marshal.StringToHGlobalUni(WebAuthnVerifier.RpId);
        var publicKey = Marshal.StringToHGlobalUni("public-key");
        var hashAlg = Marshal.StringToHGlobalUni("SHA-256");
        var json = Encoding.UTF8.GetBytes(clientDataJson);
        try
        {
            fixed (byte* pId = credentialId)
            fixed (byte* pJson = json)
            {
                var credential = new Credential { Version = 1, CbId = (uint)credentialId.Length, PbId = (nint)pId, CredentialType = publicKey };
                var clientData = new ClientData { Version = 1, CbJson = (uint)json.Length, PbJson = (nint)pJson, HashAlgId = hashAlg };
                var options = new GetAssertionOptions
                {
                    Version = 1,
                    TimeoutMs = TimeoutMs,
                    AllowList = new Credentials { Count = 1, Items = (nint)(&credential) },
                    Attachment = AttachmentCrossPlatform,
                    UserVerification = UvPreferred,
                };

                nint result;
                Check(WebAuthNAuthenticatorGetAssertion(Window(), rpId, &clientData, &options, &result));
                try
                {
                    var assertion = (Assertion*)result;
                    return (Copy(assertion->PbAuthData, assertion->CbAuthData), Copy(assertion->PbSignature, assertion->CbSignature));
                }
                finally
                {
                    WebAuthNFreeAssertion(result);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(rpId);
            Marshal.FreeHGlobal(publicKey);
            Marshal.FreeHGlobal(hashAlg);
        }
    }

    private static nint Window()
    {
        var foreground = GetForegroundWindow();
        return foreground != 0 ? foreground : GetConsoleWindow();
    }

    private static byte[] Copy(nint ptr, uint length)
    {
        var bytes = new byte[length];
        if (length > 0)
        {
            Marshal.Copy(ptr, bytes, 0, (int)length);
        }

        return bytes;
    }

    private static void Check(int hr)
    {
        if (hr == 0)
        {
            return;
        }

        if (hr is UserCancelled or NteUserCancelled)
        {
            throw new UnspokenException("Verification was cancelled.");
        }

        var name = Marshal.PtrToStringUni(WebAuthNGetErrorName(hr)) ?? "unknown";
        throw new UnspokenException($"Windows WebAuthn failed: {name} (0x{hr:X8}).");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RpEntity
    {
        public uint Version;
        public nint Id;
        public nint Name;
        public nint Icon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UserEntity
    {
        public uint Version;
        public uint CbId;
        public nint PbId;
        public nint Name;
        public nint Icon;
        public nint DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CoseParam
    {
        public uint Version;
        public nint CredentialType;
        public int Alg;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CoseParams
    {
        public uint Count;
        public nint Params;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ClientData
    {
        public uint Version;
        public uint CbJson;
        public nint PbJson;
        public nint HashAlgId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        public uint Version;
        public uint CbId;
        public nint PbId;
        public nint CredentialType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credentials
    {
        public uint Count;
        public nint Items;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Extensions
    {
        public uint Count;
        public nint Items;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MakeCredentialOptions
    {
        public uint Version;
        public uint TimeoutMs;
        public Credentials ExcludeList;
        public Extensions Extensions;
        public uint Attachment;
        public int RequireResidentKey;
        public uint UserVerification;
        public uint Attestation;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GetAssertionOptions
    {
        public uint Version;
        public uint TimeoutMs;
        public Credentials AllowList;
        public Extensions Extensions;
        public uint Attachment;
        public uint UserVerification;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialAttestation
    {
        public uint Version;
        public nint FormatType;
        public uint CbAuthData;
        public nint PbAuthData;
        public uint CbAttestation;
        public nint PbAttestation;
        public uint AttestationDecodeType;
        public nint AttestationDecode;
        public uint CbAttestationObject;
        public nint PbAttestationObject;
        public uint CbCredentialId;
        public nint PbCredentialId;

        // Version 2+
        public Extensions Extensions;

        // Version 3+
        public uint UsedTransport;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Assertion
    {
        public uint Version;
        public uint CbAuthData;
        public nint PbAuthData;
        public uint CbSignature;
        public nint PbSignature;
        public Credential Credential;
        public uint CbUserId;
        public nint PbUserId;
    }

    [LibraryImport("webauthn.dll")]
    private static partial uint WebAuthNGetApiVersionNumber();

    [LibraryImport("webauthn.dll")]
    private static partial int WebAuthNAuthenticatorMakeCredential(nint hWnd, RpEntity* rp, UserEntity* user, CoseParams* parameters,
        ClientData* clientData, MakeCredentialOptions* options, nint* attestation);

    [LibraryImport("webauthn.dll")]
    private static partial void WebAuthNFreeCredentialAttestation(nint attestation);

    [LibraryImport("webauthn.dll")]
    private static partial int WebAuthNAuthenticatorGetAssertion(nint hWnd, nint rpId, ClientData* clientData,
        GetAssertionOptions* options, nint* assertion);

    [LibraryImport("webauthn.dll")]
    private static partial void WebAuthNFreeAssertion(nint assertion);

    [LibraryImport("webauthn.dll")]
    private static partial nint WebAuthNGetErrorName(int hr);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("kernel32.dll")]
    private static partial nint GetConsoleWindow();
}
