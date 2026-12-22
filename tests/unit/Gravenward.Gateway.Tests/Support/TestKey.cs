using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>A locally generated signing key and its public JWK.</summary>
internal sealed class TestKey : IDisposable
{
    private readonly RSA? _rsa;
    private readonly ECDsa? _ecdsa;
    private readonly string? _curve;

    private TestKey(string kid, RSA rsa)
    {
        Kid = kid;
        _rsa = rsa;
    }

    private TestKey(string kid, ECDsa ecdsa, string curve)
    {
        Kid = kid;
        _ecdsa = ecdsa;
        _curve = curve;
    }

    public string Kid { get; }

    public static TestKey Rsa(string kid) => new(kid, RSA.Create(2048));

    public static TestKey EcP256(string kid) => new(kid, ECDsa.Create(ECCurve.NamedCurves.nistP256), "P-256");

    public static TestKey EcP384(string kid) => new(kid, ECDsa.Create(ECCurve.NamedCurves.nistP384), "P-384");

    public JsonObject ToJwk()
    {
        if (_rsa is not null)
        {
            var rsa = _rsa.ExportParameters(includePrivateParameters: false);
            return new JsonObject
            {
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["kid"] = Kid,
                ["n"] = Base64UrlEncoder.Encode(rsa.Modulus!),
                ["e"] = Base64UrlEncoder.Encode(rsa.Exponent!),
            };
        }

        var ec = _ecdsa!.ExportParameters(includePrivateParameters: false);
        return new JsonObject
        {
            ["kty"] = "EC",
            ["use"] = "sig",
            ["kid"] = Kid,
            ["crv"] = _curve,
            ["x"] = Base64UrlEncoder.Encode(ec.Q.X!),
            ["y"] = Base64UrlEncoder.Encode(ec.Q.Y!),
        };
    }

    public byte[] Sign(string algorithm, byte[] data)
    {
        return algorithm switch
        {
            "RS256" => _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "RS384" => _rsa!.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            "RS512" => _rsa!.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            "PS256" => _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            "ES256" => _ecdsa!.SignData(data, HashAlgorithmName.SHA256),
            "ES384" => _ecdsa!.SignData(data, HashAlgorithmName.SHA384),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "no signer for this algorithm"),
        };
    }

    /// <summary>The bytes an attacker would use as an HMAC secret in the HS256-with-public-key attack.</summary>
    public byte[] PublicKeyBytes() => _rsa is not null ? _rsa.ExportSubjectPublicKeyInfo() : _ecdsa!.ExportSubjectPublicKeyInfo();

    public void Dispose()
    {
        _rsa?.Dispose();
        _ecdsa?.Dispose();
        GC.SuppressFinalize(this);
    }
}
