using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.SecurityTests.Support;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.SecurityTests;

// TST-6 token attacks (IDN-3, IDN-4, IDN-10) through the real gateway: each is a 401 with its reason, recorded as such,
// and never reaches the older system. The positive control: a token from the same key and claims, signed properly,
// is let through on the same path.
public sealed class TokenAttackTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _target = "/api/records/R-2001";

    [Theory]
    [SecurityCase("TOK-1")]
    [InlineData("none")]
    [InlineData("None")]
    [InlineData("NONE")]
    [InlineData("none, signed with RS256")]
    [InlineData("none, no kid")]
    public async Task AlgNoneIsUnsupportedAlgorithm(string form)
    {
        await gateway.DeniedAsync(RawRequest.Get(_target, AlgNone(form)), 401, "unsupported_algorithm");

        await AssertControlAsync();
    }

    [Theory]
    [SecurityCase("TOK-2")]
    [InlineData("SPKI DER")]
    [InlineData("SPKI PEM")]
    [InlineData("JWK JSON")]
    [InlineData("modulus")]
    public async Task Hs256KeyedWithThePublicKeyIsUnsupportedAlgorithm(string secret)
    {
        var key = PublicKeyAsSecret(secret);
        var token = TestTokens.Build(
            new JsonObject { ["alg"] = "HS256", ["typ"] = "JWT", ["kid"] = gateway.Identity.Key.Kid },
            TestIdentity.Claims(),
            data => HMACSHA256.HashData(key, data));

        await gateway.DeniedAsync(RawRequest.Get(_target, token), 401, "unsupported_algorithm");

        await AssertControlAsync();
    }

    [Fact]
    [SecurityCase("TOK-3")]
    public async Task ExpiredTokenIsExpiredToken()
    {
        var now = DateTimeOffset.UtcNow;
        var token = gateway.Token(claims =>
        {
            claims["iat"] = now.AddMinutes(-40).ToUnixTimeSeconds();
            claims["nbf"] = now.AddMinutes(-40).ToUnixTimeSeconds();
            claims["exp"] = now.AddMinutes(-10).ToUnixTimeSeconds();
        });

        await gateway.DeniedAsync(RawRequest.Get(_target, token), 401, "expired_token");

        await AssertControlAsync();
    }

    [Theory]
    [SecurityCase("TOK-4")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WrongAudienceIsWrongAudience(bool asArray)
    {
        var token = gateway.Token(claims =>
            claims["aud"] = asArray ? new JsonArray("account", "someone-else") : (JsonNode?)"someone-else");

        await gateway.DeniedAsync(RawRequest.Get(_target, token), 401, "wrong_audience");

        await AssertControlAsync();
    }

    [Theory]
    [SecurityCase("TOK-5")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TokenWithoutExpIsInvalidToken(bool nullExp)
    {
        var token = gateway.Token(claims =>
        {
            if (nullExp)
            {
                claims["exp"] = null;
            }
            else
            {
                claims.Remove("exp");
            }
        });

        await gateway.DeniedAsync(RawRequest.Get(_target, token), 401, "invalid_token");

        await AssertControlAsync();
    }

    private string AlgNone(string form)
    {
        var key = gateway.Identity.Key;
        var claims = TestIdentity.Claims();
        JsonObject Header(string alg, bool withKid)
        {
            var header = new JsonObject { ["alg"] = alg, ["typ"] = "JWT" };
            if (withKid)
            {
                header["kid"] = key.Kid;
            }

            return header;
        }

        return form switch
        {
            "none" => TestTokens.Build(Header("none", withKid: true), claims, _ => []),
            "None" => TestTokens.Build(Header("None", withKid: true), claims, _ => []),
            "NONE" => TestTokens.Build(Header("NONE", withKid: true), claims, _ => []),
            "none, signed with RS256" =>
                TestTokens.Build(Header("none", withKid: true), claims, data => key.Sign("RS256", data)),
            "none, no kid" => TestTokens.Unsigned(claims),
            _ => throw new ArgumentOutOfRangeException(nameof(form), form, "no such form"),
        };
    }

    // The bytes an attacker might take for the HMAC secret: the forms in which the public key is published or shared.
    private byte[] PublicKeyAsSecret(string form)
    {
        var key = gateway.Identity.Key;
        return form switch
        {
            "SPKI DER" => key.PublicKeyBytes(),
            "SPKI PEM" => Encoding.ASCII.GetBytes(PemEncoding.WriteString("PUBLIC KEY", key.PublicKeyBytes())),
            "JWK JSON" => Encoding.UTF8.GetBytes(key.ToJwk().ToJsonString()),
            "modulus" => Base64UrlEncoder.DecodeBytes(key.ToJwk()["n"]!.GetValue<string>()),
            _ => throw new ArgumentOutOfRangeException(nameof(form), form, "no such form"),
        };
    }

    // The same claims and key, signed with RS256, are let through.
    private async Task AssertControlAsync()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(_target, gateway.Token()));

        Assert.Equal(_target, forwarded.Echo.Path);
    }
}
