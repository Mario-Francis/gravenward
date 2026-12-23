using System.Text.Json.Nodes;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Tests.Tokens;

// T10 follow-up: text the validator reads that holds an escaped lone surrogate gives 401 invalid_token, never an
// exception, so such text never reaches the audit writer, which refuses it (section 7.3).
public sealed class LoneSurrogateTests : IAsyncLifetime
{
    private const string _issuer = "https://idp.example.test/realms/test";
    private const string _header = """{"alg":"RS256","kid":"k1"}""";

    // A JsonObject cannot hold a lone surrogate, so the payload is written with these markers, which are then replaced
    // in the JSON text by the escapes they stand for.
    private const string _loneHigh = "LoneHighMarker";
    private const string _loneLow = "LoneLowMarker";
    private const string _pair = "SurrogatePairMarker";

    private readonly TestKey _key = TestKey.Rsa("k1");
    private readonly FakeIdentityProvider _idp;
    private readonly TestGateway _gateway;

    public LoneSurrogateTests()
    {
        _idp = new FakeIdentityProvider("idp", _issuer, _key);
        _gateway = new TestGateway(_idp);
    }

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
    public async Task LoneSurrogateInSubGivesInvalidToken()
    {
        var claims = Claims();
        claims["sub"] = _loneHigh;

        AssertRejectedForIssuer(await ValidateAsync(claims));
    }

    [Fact]
    public async Task LoneSurrogateInClientGivesInvalidToken()
    {
        var claims = Claims();
        claims["azp"] = _loneLow;

        AssertRejectedForIssuer(await ValidateAsync(claims));
    }

    [Fact]
    public async Task LoneSurrogateInARoleArrayItemGivesInvalidToken()
    {
        var claims = Claims();
        claims["roles"] = new JsonArray("ok", _loneLow);

        AssertRejectedForIssuer(await ValidateAsync(claims));
    }

    [Fact]
    public async Task LoneSurrogateInASpaceSeparatedScopeStringGivesInvalidToken()
    {
        var claims = Claims();
        claims["scp"] = "records.read " + _loneHigh;

        AssertRejectedForIssuer(await ValidateAsync(claims));
    }

    [Fact]
    public async Task SurrogatePairInSubIsMappedToItsCharacter()
    {
        var claims = Claims();
        claims["sub"] = "user-" + _pair;

        var check = await ValidateAsync(claims);

        TokenAssert.Accepted("idp", check);
        Assert.Equal("user-\U0001F600", check.Subject);
    }

    // Only the mapped claims are read as text; an unmapped one inside an object is never unescaped.
    [Fact]
    public async Task LoneSurrogateInANestedUnmappedClaimIsAccepted()
    {
        var claims = Claims();
        claims["ext"] = new JsonObject { ["note"] = _loneHigh };

        var check = await ValidateAsync(claims);

        TokenAssert.Accepted("idp", check);
        Assert.Equal("user-1", check.Subject);
        Assert.Equal("client-1", check.Client);
    }

    // The token library reads every top-level claim when it checks the signature (step 4) and may refuse this one
    // there, so either outcome is allowed; an exception or a 503 is not.
    [Fact]
    public async Task LoneSurrogateInATopLevelUnmappedClaimGivesNoException()
    {
        var claims = Claims();
        claims["note"] = _loneHigh;

        var check = await ValidateAsync(claims);

        if (check.Succeeded)
        {
            TokenAssert.Accepted("idp", check);
            Assert.Equal("user-1", check.Subject);
        }
        else
        {
            AssertRejectedForIssuer(check);
        }
    }

    // Step 3.
    [Fact]
    public async Task LoneSurrogateInIssGivesInvalidToken()
    {
        var claims = Claims();
        claims["iss"] = _loneHigh;

        var check = await ValidateAsync(claims);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Null(check.IssuerName);
    }

    // Step 1.
    [Fact]
    public async Task LoneSurrogateInAlgGivesInvalidToken()
    {
        var check = await ValidateAsync(Claims(), """{"alg":"\ud800","kid":"k1"}""");

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Null(check.IssuerName);
    }

    [Fact]
    public async Task LoneSurrogateInAHeaderMemberNameGivesInvalidToken()
    {
        var check = await ValidateAsync(Claims(), """{"alg":"RS256","kid":"k1","\ud800":"x"}""");

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Null(check.IssuerName);
    }

    [Fact]
    public async Task LoneSurrogateInAPayloadMemberNameGivesInvalidToken()
    {
        var claims = Claims();
        claims[_loneLow] = 1;

        var check = await ValidateAsync(claims);

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Null(check.IssuerName);
    }

    // A key ID that cannot be read is treated as no key ID, so it uses up no key refresh (IDN-2).
    [Fact]
    public async Task LoneSurrogateInKidGivesInvalidTokenWithoutARefresh()
    {
        var keyFetches = _idp.KeyFetches;

        var check = await ValidateAsync(Claims(), """{"alg":"RS256","kid":"\udc00"}""");

        AssertRejectedForIssuer(check);
        Assert.Equal(keyFetches, _idp.KeyFetches);
    }

    private static void AssertRejectedForIssuer(TokenCheck check)
    {
        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Equal("idp", check.IssuerName);
    }

    private JsonObject Claims() => TestTokens.Claims(_issuer, _gateway.Time.Now);

    private Task<TokenCheck> ValidateAsync(JsonObject claims, string header = _header)
    {
        var payload = claims.ToJsonString()
            .Replace(_loneHigh, @"\ud800", StringComparison.Ordinal)
            .Replace(_loneLow, @"\udc00", StringComparison.Ordinal)
            .Replace(_pair, @"\ud83d\ude00", StringComparison.Ordinal);
        return _gateway.ValidateAsync(TestTokens.BuildRaw(header, payload, _key));
    }
}
