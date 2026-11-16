using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Unspoken.Core;

/// <summary>Just enough CBOR (RFC 8949) to read WebAuthn COSE keys and authenticator data.</summary>
internal sealed class MiniCbor(byte[] data, int offset = 0)
{
    private const int MaxDepth = 16;

    public int Position { get; private set; } = offset;

    /// <summary>Returns long, byte[], string, bool, null, List&lt;object?&gt; or Dictionary&lt;object, object?&gt;.</summary>
    public object? ReadValue(int depth = 0)
    {
        if (depth > MaxDepth)
        {
            throw new FormatException("CBOR nesting too deep.");
        }

        var (major, arg) = ReadHead();
        switch (major)
        {
            case 0:
                return ToLong(arg);
            case 1:
                return -1 - ToLong(arg);
            case 2:
                return ReadBytes(arg);
            case 3:
                return Encoding.UTF8.GetString(ReadBytes(arg));
            case 4:
            {
                var list = new List<object?>();
                for (ulong i = 0; i < arg; i++)
                {
                    list.Add(ReadValue(depth + 1));
                }

                return list;
            }

            case 5:
            {
                var map = new Dictionary<object, object?>();
                for (ulong i = 0; i < arg; i++)
                {
                    var key = ReadValue(depth + 1) ?? throw new FormatException("Null CBOR map key.");
                    map[key] = ReadValue(depth + 1);
                }

                return map;
            }

            case 6:
                return ReadValue(depth + 1); // ignore tags
            default:
                return arg switch
                {
                    20 => false,
                    21 => true,
                    22 => null,
                    _ => throw new FormatException("Unsupported CBOR simple value."),
                };
        }
    }

    private (int Major, ulong Arg) ReadHead()
    {
        var initial = Next();
        var info = initial & 0x1f;
        ulong arg = info switch
        {
            < 24 => (ulong)info,
            24 => Next(),
            25 => BinaryPrimitives.ReadUInt16BigEndian(ReadSpan(2)),
            26 => BinaryPrimitives.ReadUInt32BigEndian(ReadSpan(4)),
            27 => BinaryPrimitives.ReadUInt64BigEndian(ReadSpan(8)),
            _ => throw new FormatException("Indefinite-length CBOR is not supported."),
        };
        return (initial >> 5, arg);
    }

    private byte Next() => Position < data.Length ? data[Position++] : throw new FormatException("Truncated CBOR.");

    private ReadOnlySpan<byte> ReadSpan(int length)
    {
        if (length < 0 || length > data.Length - Position)
        {
            throw new FormatException("Truncated CBOR.");
        }

        var span = data.AsSpan(Position, length);
        Position += length;
        return span;
    }

    private byte[] ReadBytes(ulong length) =>
        length > int.MaxValue ? throw new FormatException("Truncated CBOR.") : ReadSpan((int)length).ToArray();

    private static long ToLong(ulong value) => value > long.MaxValue ? throw new FormatException("CBOR integer out of range.") : (long)value;
}

public sealed record AuthenticatorData(byte[] RpIdHash, byte Flags, uint SignCount, byte[]? CredentialId, byte[]? CosePublicKey)
{
    public bool UserPresent => (Flags & 0x01) != 0;
    public bool UserVerified => (Flags & 0x04) != 0;
}

/// <summary>
/// Verifies WebAuthn / FIDO2 registrations and assertions (ES256 and RS256) without third-party libraries.
/// Used to prove a human touched a physical security key.
/// </summary>
public static class WebAuthnVerifier
{
    public const string RpId = "unspoken.local";
    public const string Origin = "unspoken://local";

    public static string ClientDataJson(string type, byte[] challenge) =>
        $$"""{"type":"{{type}}","challenge":"{{Base64Url(challenge)}}","origin":"{{Origin}}","crossOrigin":false}""";

    public static AuthenticatorData ParseAuthenticatorData(byte[] authData)
    {
        if (authData.Length < 37)
        {
            throw new FormatException("Authenticator data too short.");
        }

        var flags = authData[32];
        var signCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        byte[]? credentialId = null;
        byte[]? cose = null;
        if ((flags & 0x40) != 0) // attested credential data present
        {
            var p = 37 + 16; // skip AAGUID
            if (authData.Length < p + 2)
            {
                throw new FormatException("Truncated attested credential data.");
            }

            var idLength = BinaryPrimitives.ReadUInt16BigEndian(authData.AsSpan(p, 2));
            p += 2;
            if (authData.Length < p + idLength)
            {
                throw new FormatException("Truncated credential id.");
            }

            credentialId = authData.AsSpan(p, idLength).ToArray();
            p += idLength;
            var reader = new MiniCbor(authData, p);
            reader.ReadValue();
            cose = authData.AsSpan(p, reader.Position - p).ToArray();
        }

        return new AuthenticatorData(authData[..32], flags, signCount, credentialId, cose);
    }

    /// <summary>Converts a COSE_Key (EC2/P-256/ES256 or RSA/RS256) to (algorithm, SubjectPublicKeyInfo DER).</summary>
    public static (string Algorithm, byte[] PublicKey) CoseToPublicKey(byte[] cose)
    {
        if (new MiniCbor(cose).ReadValue() is not Dictionary<object, object?> map)
        {
            throw new FormatException("COSE key is not a map.");
        }

        var kty = map.GetValueOrDefault(1L) as long?;
        var alg = map.GetValueOrDefault(3L) as long?;
        if (kty == 2 && alg == -7)
        {
            if (map.GetValueOrDefault(-1L) as long? != 1 || map.GetValueOrDefault(-2L) is not byte[] { Length: 32 } x ||
                map.GetValueOrDefault(-3L) is not byte[] { Length: 32 } y)
            {
                throw new FormatException("Unsupported EC2 key (only P-256).");
            }

            return ("ES256", ImportKey(() =>
            {
                using var ec = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });
                return ec.ExportSubjectPublicKeyInfo();
            }));
        }

        if (kty == 3 && alg == -257)
        {
            if (map.GetValueOrDefault(-1L) is not byte[] n || map.GetValueOrDefault(-2L) is not byte[] e)
            {
                throw new FormatException("Malformed RSA key.");
            }

            return ("RS256", ImportKey(() =>
            {
                using var rsa = RSA.Create(new RSAParameters { Modulus = n, Exponent = e });
                return rsa.ExportSubjectPublicKeyInfo();
            }));
        }

        throw new FormatException($"Unsupported key type (kty={kty}, alg={alg}). Unspoken supports ES256 and RS256.");

        // Off-curve points or odd RSA sizes: Windows CNG reports them as PlatformNotSupported, others as Cryptographic.
        static byte[] ImportKey(Func<byte[]> import)
        {
            try
            {
                return import();
            }
            catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
            {
                throw new FormatException("The security key sent an invalid public key.", ex);
            }
        }
    }

    /// <summary>
    /// Checks an assertion: correct relying party, user present (and verified if required), and a valid signature
    /// over authenticatorData || clientDataHash by the enrolled key.
    /// </summary>
    public static bool VerifyAssertion(string algorithm, byte[] publicKey, byte[] authData, byte[] clientDataHash, byte[] signature,
        bool requireUserVerification)
    {
        AuthenticatorData parsed;
        try
        {
            parsed = ParseAuthenticatorData(authData);
        }
        catch (FormatException)
        {
            return false;
        }

        if (!CryptographicOperations.FixedTimeEquals(parsed.RpIdHash, SHA256.HashData(Encoding.UTF8.GetBytes(RpId)))
            || !parsed.UserPresent || (requireUserVerification && !parsed.UserVerified))
        {
            return false;
        }

        var signed = new byte[authData.Length + clientDataHash.Length];
        authData.CopyTo(signed, 0);
        clientDataHash.CopyTo(signed, authData.Length);

        try
        {
            switch (algorithm)
            {
                case "ES256":
                {
                    using var ec = ECDsa.Create();
                    ec.ImportSubjectPublicKeyInfo(publicKey, out _);
                    return ec.VerifyData(signed, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                }

                case "RS256":
                {
                    using var rsa = RSA.Create();
                    rsa.ImportSubjectPublicKeyInfo(publicKey, out _);
                    return rsa.VerifyData(signed, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

                default:
                    return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>libfido2 tools print authenticator data wrapped as a CBOR byte string; unwrap if so.</summary>
    public static byte[] UnwrapCborByteString(byte[] data)
    {
        if (data.Length > 0 && data[0] >> 5 == 2)
        {
            try
            {
                var reader = new MiniCbor(data);
                if (reader.ReadValue() is byte[] inner && reader.Position == data.Length)
                {
                    return inner;
                }
            }
            catch (FormatException)
            {
                // Not wrapped.
            }
        }

        return data;
    }

    public static string Base64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
