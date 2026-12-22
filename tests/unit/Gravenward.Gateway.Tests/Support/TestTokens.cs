using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>Builds tokens by hand, so tests control every header and claim, including broken ones.</summary>
internal static class TestTokens
{
    public const string Audience = "gateway";

    public static JsonObject Claims(string issuer, DateTimeOffset now) => new()
    {
        ["iss"] = issuer,
        ["aud"] = Audience,
        ["sub"] = "user-1",
        ["azp"] = "client-1",
        ["iat"] = now.ToUnixTimeSeconds(),
        ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
        ["exp"] = now.AddMinutes(10).ToUnixTimeSeconds(),
    };

    public static string Sign(TestKey key, JsonObject payload, string algorithm = "RS256", bool withKid = true)
    {
        var header = new JsonObject { ["alg"] = algorithm, ["typ"] = "JWT" };
        if (withKid)
        {
            header["kid"] = key.Kid;
        }

        return Build(header, payload, data => key.Sign(algorithm, data));
    }

    public static string Build(JsonObject header, JsonObject payload, Func<byte[], byte[]> sign)
    {
        var signingInput = Encode(header) + "." + Encode(payload);
        return signingInput + "." + Base64UrlEncoder.Encode(sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    public static string BuildRaw(string headerJson, string payloadJson, TestKey key, string algorithm = "RS256")
    {
        var signingInput = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(headerJson)) + "."
            + Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payloadJson));
        return signingInput + "." + Base64UrlEncoder.Encode(key.Sign(algorithm, Encoding.ASCII.GetBytes(signingInput)));
    }

    public static string Unsigned(JsonObject payload) =>
        Encode(new JsonObject { ["alg"] = "none", ["typ"] = "JWT" }) + "." + Encode(payload) + ".";

    public static string Hs256WithPublicKey(TestKey key, JsonObject payload)
    {
        var secret = key.PublicKeyBytes();
        return Build(
            new JsonObject { ["alg"] = "HS256", ["typ"] = "JWT", ["kid"] = key.Kid },
            payload,
            data => HMACSHA256.HashData(secret, data));
    }

    /// <summary>Signed with RS256 bytes but labelled with another algorithm.</summary>
    public static string Labelled(TestKey key, string algorithm, JsonObject payload) =>
        Build(new JsonObject { ["alg"] = algorithm, ["typ"] = "JWT", ["kid"] = key.Kid }, payload, data => key.Sign("RS256", data));

    /// <summary>Five segments with a JWE header; nothing in it is really encrypted.</summary>
    public static string JweShaped() =>
        Encode(new JsonObject { ["alg"] = "RSA-OAEP", ["enc"] = "A256GCM", ["kid"] = "k" }) + ".a2V5.aXZpdml2aXZpdg.Y2lwaGVy.dGFndGFndGFn";

    /// <summary>Changes one character in the middle of the signature.</summary>
    public static string TamperSignature(string token)
    {
        var chars = token.ToCharArray();
        var index = token.LastIndexOf('.') + 10;
        chars[index] = chars[index] == 'A' ? 'B' : 'A';
        return new string(chars);
    }

    public static string SignatureSegment(string token) => token[(token.LastIndexOf('.') + 1)..];

    private static string Encode(JsonObject node) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(node.ToJsonString()));
}
