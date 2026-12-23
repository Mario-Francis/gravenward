using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: one test per IDN-10 step, in order, plus the IDN-3 and IDN-4 cases.
public sealed class TokenValidationOrderTests : IAsyncLifetime
{
    private const string _issuer = "https://idp.example.test/realms/test";

    private readonly TestKey _key = TestKey.Rsa("k1");
    private readonly FakeIdentityProvider _idp;
    private readonly TestGateway _gateway;

    public TokenValidationOrderTests()
    {
        _idp = new FakeIdentityProvider("idp", _issuer, _key);
        _gateway = new TestGateway(_idp);
    }

    private DateTimeOffset Now => _gateway.Time.Now;

    public async ValueTask InitializeAsync()
    {
        await _gateway.LoadAllAsync();
        Assert.True(_gateway.State("idp").IsLoaded);
    }

    public async ValueTask DisposeAsync()
    {
        await _gateway.DisposeAsync();
        _key.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task ValidTokenIsAccepted()
    {
        var check = await _gateway.ValidateAsync(TestTokens.Sign(_key, Claims()));

        TokenAssert.Accepted("idp", check);
        Assert.Equal("user-1", check.Subject);
        Assert.Equal("client-1", check.Client);
    }

    [Fact]
    public async Task NoAuthorizationHeaderGivesMissingToken()
    {
        TokenAssert.Rejected(TokenReasons.MissingToken, await _gateway.ValidateHeadersAsync());
    }

    [Fact]
    public async Task TwoAuthorizationHeadersGiveInvalidToken()
    {
        var token = TestTokens.Sign(_key, Claims());

        var check = await _gateway.ValidateHeadersAsync("Bearer " + token, "Bearer " + token);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
    }

    [Fact]
    public async Task BasicAndBearerHeadersTogetherGiveInvalidToken()
    {
        var token = TestTokens.Sign(_key, Claims());

        var check = await _gateway.ValidateHeadersAsync("Basic dXNlcjpwYXNzd29yZA==", "Bearer " + token);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
    }

    // A proxy may join repeated headers into one comma-separated value.
    [Fact]
    public async Task CommaJoinedBearerHeadersGiveInvalidToken()
    {
        var token = TestTokens.Sign(_key, Claims());

        var check = await _gateway.ValidateHeadersAsync("Bearer " + token + ", Bearer " + token);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
    }

    [Fact]
    public async Task TokenInQueryStringIsIgnored()
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString("?access_token=" + TestTokens.Sign(_key, Claims()));

        TokenAssert.Rejected(TokenReasons.MissingToken, await _gateway.ValidateRequestAsync(context.Request));
    }

    [Fact]
    public async Task TokenInCookieIsIgnored()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = "access_token=" + TestTokens.Sign(_key, Claims());

        TokenAssert.Rejected(TokenReasons.MissingToken, await _gateway.ValidateRequestAsync(context.Request));
    }

    [Theory]
    [InlineData("Bearer")]
    [InlineData("bearer")]
    [InlineData("BEARER")]
    [InlineData("bEaReR")]
    public async Task SchemeNameIsCaseInsensitive(string scheme)
    {
        var check = await _gateway.ValidateHeadersAsync(scheme + " " + TestTokens.Sign(_key, Claims()));

        TokenAssert.Accepted("idp", check);
    }

    [Theory]
    [InlineData("Basic dXNlcjpwYXNzd29yZA==")]
    [InlineData("Digest username=\"x\"")]
    [InlineData("")]
    [InlineData("Bearer-ish abc")]
    public async Task OtherSchemesGiveMissingToken(string header)
    {
        TokenAssert.Rejected(TokenReasons.MissingToken, await _gateway.ValidateHeadersAsync(header));
    }

    [Theory]
    [InlineData("Bearer")]
    [InlineData("Bearer ")]
    [InlineData("Bearer    ")]
    public async Task BearerWithoutTokenGivesInvalidToken(string header)
    {
        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateHeadersAsync(header));
    }

    // Step 1.
    [Theory]
    [InlineData("not-a-token")]
    [InlineData("a.b")]
    [InlineData("a.b.c")]
    [InlineData("a..c")]
    [InlineData("a.b.c.d")]
    [InlineData("a.b.c.d.e.f")]
    [InlineData("eyJhbGciOiJSUzI1NiJ9.bm90IGpzb24.c2ln")]
    [InlineData("eyJhbGciOiJSUzI1NiJ9.WyJhcnJheSJd.c2ln")]
    public async Task MalformedTokenGivesInvalidToken(string token)
    {
        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token));
    }

    [Fact]
    public async Task EncryptedTokenGivesInvalidToken()
    {
        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.JweShaped()));
    }

    [Fact]
    public async Task DuplicateClaimNamesGiveInvalidToken()
    {
        var exp = Now.AddMinutes(5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var payload = $$"""{"iss":"https://other.example.test","iss":"{{_issuer}}","aud":"{{TestTokens.Audience}}","exp":{{exp}}}""";
        var token = TestTokens.BuildRaw("""{"alg":"RS256","kid":"k1"}""", payload, _key);

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token));
    }

    // Step 2.
    [Fact]
    public async Task AlgNoneGivesUnsupportedAlgorithm()
    {
        TokenAssert.Rejected(TokenReasons.UnsupportedAlgorithm, await _gateway.ValidateAsync(TestTokens.Unsigned(Claims())));
    }

    // A lone surrogate in a member name makes the JSON malformed at step 1, so the first failure is invalid_token even
    // with alg none, and the token never reaches issuer choice, signature checking or a key refresh.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LoneSurrogateMemberNameIsMalformedBeforeAlgorithmCheck(bool inHeader)
    {
        var exp = Now.AddMinutes(5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var header = inHeader ? """{"alg":"none","typ":"JWT","\ud800x":"y"}""" : """{"alg":"none","typ":"JWT"}""";
        var extra = inHeader ? "" : ",\"\\ud800x\":\"y\"";
        var payload = $$"""{"iss":"{{_issuer}}","aud":"{{TestTokens.Audience}}","exp":{{exp}},"sub":"s"{{extra}}}""";
        var token = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(header)) + "."
            + Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payload)) + ".";
        var keyFetches = _idp.KeyFetches;

        var check = await _gateway.ValidateAsync(token);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Null(check.IssuerName);
        Assert.Equal(keyFetches, _idp.KeyFetches);
    }

    [Fact]
    public async Task Hs256SignedWithThePublicKeyGivesUnsupportedAlgorithm()
    {
        var check = await _gateway.ValidateAsync(TestTokens.Hs256WithPublicKey(_key, Claims()));

        TokenAssert.Rejected(TokenReasons.UnsupportedAlgorithm, check);
    }

    [Theory]
    [InlineData("ES512")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    [InlineData("EdDSA")]
    [InlineData("rs256")]
    [InlineData("RS256 ")]
    public async Task UnlistedAlgorithmGivesUnsupportedAlgorithm(string algorithm)
    {
        var check = await _gateway.ValidateAsync(TestTokens.Labelled(_key, algorithm, Claims()));

        TokenAssert.Rejected(TokenReasons.UnsupportedAlgorithm, check);
    }

    // RFC 7515 makes alg required, so a header without a string alg is not a well-formed JWT (step 1).
    [Fact]
    public async Task MissingAlgGivesInvalidToken()
    {
        var token = TestTokens.Build(new JsonObject { ["kid"] = "k1" }, Claims(), data => _key.Sign("RS256", data));

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token));
    }

    [Fact]
    public async Task NonStringAlgGivesInvalidToken()
    {
        var token = TestTokens.Build(new JsonObject { ["alg"] = 256, ["kid"] = "k1" }, Claims(), data => _key.Sign("RS256", data));

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token));
    }

    // The algorithm step comes before any claim is read, even a claim of the wrong type.
    [Fact]
    public async Task UnsupportedAlgorithmWinsOverABadExp()
    {
        var claims = Claims();
        claims["exp"] = "soon";

        TokenAssert.Rejected(TokenReasons.UnsupportedAlgorithm, await _gateway.ValidateAsync(TestTokens.Labelled(_key, "HS256", claims)));
    }

    // Step 3.
    [Fact]
    public async Task MissingIssGivesInvalidToken()
    {
        var claims = Claims();
        claims.Remove("iss");

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task IssThatIsNotAStringGivesInvalidToken()
    {
        var claims = Claims();
        claims["iss"] = 42;

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task UnknownIssGivesWrongIssuer()
    {
        var claims = Claims();
        claims["iss"] = "https://elsewhere.example.test/realms/test";

        TokenAssert.Rejected(TokenReasons.WrongIssuer, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    // Step 4.
    [Fact]
    public async Task SignatureFromAnotherKeyWithTheSameKidGivesInvalidToken()
    {
        using var attacker = TestKey.Rsa(_key.Kid);
        var keyFetches = _idp.KeyFetches;

        var check = await _gateway.ValidateAsync(TestTokens.Sign(attacker, Claims()));

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Equal("idp", check.IssuerName);
        Assert.Equal(keyFetches, _idp.KeyFetches);
    }

    [Fact]
    public async Task TamperedSignatureGivesInvalidToken()
    {
        var token = TestTokens.TamperSignature(TestTokens.Sign(_key, Claims()));

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token));
    }

    [Fact]
    public async Task TamperedPayloadGivesInvalidToken()
    {
        var token = TestTokens.Sign(_key, Claims());
        var parts = token.Split('.');
        var claims = Claims();
        claims["sub"] = "admin";
        var forged = TestTokens.Sign(_key, claims).Split('.')[1];

        var check = await _gateway.ValidateAsync(parts[0] + "." + forged + "." + parts[2]);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
    }

    [Fact]
    public async Task EmptySignatureWithAnAllowedAlgorithmGivesInvalidToken()
    {
        var token = TestTokens.Sign(_key, Claims());

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(token[..(token.LastIndexOf('.') + 1)]));
    }

    [Fact]
    public async Task UnknownKidIsRefreshedOnceThenGivesInvalidToken()
    {
        using var unknown = TestKey.Rsa("k-unknown");
        var keyFetches = _idp.KeyFetches;

        var first = await _gateway.ValidateAsync(TestTokens.Sign(unknown, Claims()));

        TokenAssert.Rejected(TokenReasons.InvalidToken, first);
        Assert.Equal(keyFetches + 1, _idp.KeyFetches);

        // IDN-2: within the refresh interval, a second unknown key ID does not fetch again.
        var second = await _gateway.ValidateAsync(TestTokens.Sign(unknown, Claims()));

        TokenAssert.Rejected(TokenReasons.InvalidToken, second);
        Assert.Equal(keyFetches + 1, _idp.KeyFetches);
    }

    [Fact]
    public async Task RotatedKeyWorksAfterRefresh()
    {
        using var rotated = TestKey.Rsa("k2");
        _idp.SetKeys(rotated);
        var keyFetches = _idp.KeyFetches;

        var check = await _gateway.ValidateAsync(TestTokens.Sign(rotated, Claims()));

        TokenAssert.Accepted("idp", check);
        Assert.Equal(keyFetches + 1, _idp.KeyFetches);
    }

    [Fact]
    public async Task TokenWithoutKidIsCheckedAgainstAllKeys()
    {
        using var first = TestKey.Rsa("first");
        using var second = TestKey.Rsa("second");
        var idp = new FakeIdentityProvider("multi", "https://multi.example.test/realms/test", first, second);
        await using var gateway = new TestGateway(idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(idp.DiscoveryIssuer, gateway.Time.Now);

        var check = await gateway.ValidateAsync(TestTokens.Sign(second, claims, withKid: false));

        TokenAssert.Accepted("multi", check);
    }

    [Fact]
    public async Task TokenWithoutKidAndNoMatchingKeyGivesInvalidToken()
    {
        using var other = TestKey.Rsa("other");
        var keyFetches = _idp.KeyFetches;

        var check = await _gateway.ValidateAsync(TestTokens.Sign(other, Claims(), withKid: false));

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Equal(keyFetches, _idp.KeyFetches);
    }

    // Step 5.
    [Fact]
    public async Task MissingExpGivesInvalidToken()
    {
        var claims = Claims();
        claims.Remove("exp");

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task ExpThatIsNotANumberGivesInvalidToken()
    {
        var claims = Claims();
        claims["exp"] = Now.AddMinutes(5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task ExpiredTokenGivesExpiredToken()
    {
        var claims = Claims();
        claims["exp"] = Now.AddMinutes(-10).ToUnixTimeSeconds();

        TokenAssert.Rejected(TokenReasons.ExpiredToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task FutureNbfGivesNotYetValid()
    {
        var claims = Claims();
        claims["nbf"] = Now.AddMinutes(10).ToUnixTimeSeconds();

        TokenAssert.Rejected(TokenReasons.NotYetValid, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task NbfThatIsNotANumberGivesInvalidToken()
    {
        var claims = Claims();
        claims["nbf"] = "yesterday";

        TokenAssert.Rejected(TokenReasons.InvalidToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task MissingNbfIsAllowed()
    {
        var claims = Claims();
        claims.Remove("nbf");

        TokenAssert.Accepted("idp", await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    // IDN-3: a token is expired on or after exp plus the skew, and a skew of 0 means none.
    [Theory]
    [InlineData(120, 0, true)]
    [InlineData(120, 119, true)]
    [InlineData(120, 120, false)]
    [InlineData(30, 29, true)]
    [InlineData(30, 30, false)]
    [InlineData(0, -1, true)]
    [InlineData(0, 0, false)]
    [InlineData(0, 1, false)]
    public async Task ExpiryHonoursClockSkew(int skewSeconds, int secondsAfterExp, bool accepted)
    {
        var idp = new FakeIdentityProvider("idp", _issuer, _key);
        await using var gateway = new TestGateway(skewSeconds, idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_issuer, gateway.Time.Now);
        var exp = gateway.Time.Now.AddMinutes(10);
        claims["exp"] = exp.ToUnixTimeSeconds();
        gateway.Time.Now = exp.AddSeconds(secondsAfterExp);

        var check = await gateway.ValidateAsync(TestTokens.Sign(_key, claims));

        if (accepted)
        {
            TokenAssert.Accepted("idp", check);
        }
        else
        {
            TokenAssert.Rejected(TokenReasons.ExpiredToken, check);
        }
    }

    [Theory]
    [InlineData(120, 0, true)]
    [InlineData(120, 120, true)]
    [InlineData(120, 121, false)]
    [InlineData(0, 0, true)]
    [InlineData(0, 1, false)]
    public async Task NotBeforeHonoursClockSkew(int skewSeconds, int secondsBeforeNbf, bool accepted)
    {
        var idp = new FakeIdentityProvider("idp", _issuer, _key);
        await using var gateway = new TestGateway(skewSeconds, idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_issuer, gateway.Time.Now);
        var nbf = gateway.Time.Now.AddMinutes(1);
        claims["nbf"] = nbf.ToUnixTimeSeconds();
        gateway.Time.Now = nbf.AddSeconds(-secondsBeforeNbf);

        var check = await gateway.ValidateAsync(TestTokens.Sign(_key, claims));

        if (accepted)
        {
            TokenAssert.Accepted("idp", check);
        }
        else
        {
            TokenAssert.Rejected(TokenReasons.NotYetValid, check);
        }
    }

    // Step 6.
    [Fact]
    public async Task WrongAudienceGivesWrongAudience()
    {
        var claims = Claims();
        claims["aud"] = "someone-else";

        TokenAssert.Rejected(TokenReasons.WrongAudience, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task MissingAudienceGivesWrongAudience()
    {
        var claims = Claims();
        claims.Remove("aud");

        TokenAssert.Rejected(TokenReasons.WrongAudience, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task AudienceArrayWithOneAllowedValueIsAccepted()
    {
        var claims = Claims();
        claims["aud"] = new JsonArray("account", TestTokens.Audience);

        TokenAssert.Accepted("idp", await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    [Fact]
    public async Task AudienceComparisonIsCaseSensitive()
    {
        var claims = Claims();
        claims["aud"] = TestTokens.Audience.ToUpperInvariant();

        TokenAssert.Rejected(TokenReasons.WrongAudience, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    // First failure decides.
    [Fact]
    public async Task ExpiredAndBadlySignedGivesInvalidToken()
    {
        var claims = Claims();
        claims["exp"] = Now.AddHours(-1).ToUnixTimeSeconds();

        var check = await _gateway.ValidateAsync(TestTokens.TamperSignature(TestTokens.Sign(_key, claims)));

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
    }

    [Fact]
    public async Task UnsupportedAlgorithmWinsOverMissingIss()
    {
        var claims = Claims();
        claims.Remove("iss");

        TokenAssert.Rejected(TokenReasons.UnsupportedAlgorithm, await _gateway.ValidateAsync(TestTokens.Unsigned(claims)));
    }

    [Fact]
    public async Task WrongIssuerWinsOverBadSignatureAndExpiry()
    {
        using var other = TestKey.Rsa("other");
        var claims = Claims();
        claims["iss"] = "https://elsewhere.example.test";
        claims["exp"] = Now.AddHours(-1).ToUnixTimeSeconds();

        TokenAssert.Rejected(TokenReasons.WrongIssuer, await _gateway.ValidateAsync(TestTokens.Sign(other, claims)));
    }

    [Fact]
    public async Task ExpiredWinsOverWrongAudience()
    {
        var claims = Claims();
        claims["exp"] = Now.AddHours(-1).ToUnixTimeSeconds();
        claims["aud"] = "someone-else";

        TokenAssert.Rejected(TokenReasons.ExpiredToken, await _gateway.ValidateAsync(TestTokens.Sign(_key, claims)));
    }

    // IDN-4.
    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("ES256")]
    [InlineData("ES384")]
    public async Task EachAllowedAlgorithmIsAccepted(string algorithm)
    {
        using var p256 = TestKey.EcP256("ec-256");
        using var p384 = TestKey.EcP384("ec-384");
        var idp = new FakeIdentityProvider("idp", _issuer, _key, p256, p384);
        await using var gateway = new TestGateway(idp);
        await gateway.LoadAllAsync();
        var key = algorithm switch
        {
            "ES256" => p256,
            "ES384" => p384,
            _ => _key,
        };

        var check = await gateway.ValidateAsync(TestTokens.Sign(key, TestTokens.Claims(_issuer, gateway.Time.Now), algorithm));

        TokenAssert.Accepted("idp", check);
    }

    private JsonObject Claims() => TestTokens.Claims(_issuer, Now);
}
