using System.Text.Json.Nodes;
using Gravenward.Core.Decisions;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.Tests.Tokens;

// T08: section 6.3 step 4 through BearerTokenValidator, and NFR-2 for faults inside token checks.
public sealed class BearerCallerAuthenticatorTests : IDisposable
{
    private const string _authority = "https://idp.example.test/realms/x";

    private readonly TestKey _key = TestKey.Rsa("k1");
    private readonly FakeIdentityProvider _idp;

    public BearerCallerAuthenticatorTests()
    {
        _idp = new FakeIdentityProvider("idp", _authority, _key);
    }

    public void Dispose()
    {
        _key.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task SuccessMapsEveryPartOfTheCaller()
    {
        await using var gateway = new TestGateway(_idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["roles"] = new JsonArray("Reader", "Writer");
        claims["scp"] = "api.read api.write";

        var result = await Authenticator(gateway, TestTokens.Sign(_key, claims)).AuthenticateAsync(TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded);
        Assert.Equal(200, result.StatusCode);
        Assert.False(result.Caller.IsAnonymous);
        Assert.Equal("idp", result.Caller.Issuer);
        Assert.Equal("user-1", result.Caller.Subject);
        Assert.Equal("client-1", result.Caller.Client);
        Assert.Equal("Reader,Writer", TokenAssert.Join(result.Caller.Roles));
        Assert.Equal("api.read,api.write", TokenAssert.Join(result.Caller.Scopes));
    }

    [Fact]
    public async Task TokenWithoutSubjectIsSignedInWithNoSubject()
    {
        await using var gateway = new TestGateway(_idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims.Remove("sub");
        claims["scp"] = "api.read";

        var result = await Authenticator(gateway, TestTokens.Sign(_key, claims)).AuthenticateAsync(TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded);
        Assert.False(result.Caller.IsAnonymous);
        Assert.NotSame(Caller.Anonymous, result.Caller);
        Assert.Null(result.Caller.Subject);
        Assert.Equal("idp", result.Caller.Issuer);

        var decision = await DecideAsync(gateway, TestTokens.Sign(_key, claims));
        Assert.True(decision.IsAllowed);
        Assert.NotNull(decision.Caller);
        Assert.False(decision.Caller.IsAnonymous);
        Assert.Null(decision.Caller.Subject);
    }

    [Theory]
    [InlineData(TokenReasons.MissingToken, 401)]
    [InlineData(TokenReasons.InvalidToken, 401)]
    [InlineData(TokenReasons.ExpiredToken, 401)]
    [InlineData(TokenReasons.NotYetValid, 401)]
    [InlineData(TokenReasons.WrongIssuer, 401)]
    [InlineData(TokenReasons.WrongAudience, 401)]
    [InlineData(TokenReasons.UnsupportedAlgorithm, 401)]
    [InlineData(TokenReasons.IssuerUnavailable, 503)]
    public void EveryFailureReasonMaps(string reason, int status)
    {
        var result = BearerCallerAuthenticator.ToResult(TokenCheck.Fail(reason, "idp"));

        Assert.False(result.Succeeded);
        Assert.Equal(reason, result.FailureReason);
        Assert.Equal(status, result.StatusCode);
        Assert.Null(result.Caller);
    }

    [Fact]
    public async Task DecisionUsesTheTokenFromTheHeaders()
    {
        await using var gateway = new TestGateway(_idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["scp"] = "api.read";

        var allowed = await DecideAsync(gateway, TestTokens.Sign(_key, claims));
        var missing = await DecideAsync(gateway, token: null);
        var expired = await DecideAsync(gateway, TestTokens.Sign(_key, WithExpiry(claims, gateway.Time.Now.AddHours(-1))));

        Assert.True(allowed.IsAllowed);
        Assert.Equal("read", allowed.Rule?.Id);
        Assert.Equal("user-1", allowed.Caller?.Subject);
        AssertDenied("missing_token", 401, missing);
        AssertDenied("expired_token", 401, expired);
    }

    [Fact]
    public async Task IssuerNotYetLoadedIsIssuerUnavailable()
    {
        _idp.Unreachable = true;
        await using var gateway = new TestGateway(_idp);
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["scp"] = "api.read";

        AssertDenied("issuer_unavailable", 503, await DecideAsync(gateway, TestTokens.Sign(_key, claims)));
    }

    // NFR-2: the identity provider fails inside GetConfigurationAsync, which throws because no keys were ever cached.
    [Fact]
    public async Task ExceptionFromGetConfigurationAsyncIsInternalError()
    {
        _idp.Unreachable = true;
        await using var gateway = new TestGateway(_idp);
        Assert.Null(gateway.Registry.TryMarkLoaded(gateway.State("idp"), _idp.DiscoveryIssuer));
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["scp"] = "api.read";
        var token = TestTokens.Sign(_key, claims);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Authenticator(gateway, token).AuthenticateAsync(TestContext.Current.CancellationToken));
        var decision = await DecideAsync(gateway, token);

        AssertDenied("internal_error", 503, decision);
        Assert.Null(decision.Caller);
    }

    // NFR-2: a fault after the signature check, in the lifetime check.
    [Fact]
    public async Task ExceptionDuringValidationIsInternalError()
    {
        await using var gateway = new TestGateway(_idp);
        await gateway.LoadAllAsync();
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["scp"] = "api.read";
        var token = TestTokens.Sign(_key, claims);
        gateway.Time.Fault = new InvalidOperationException("clock fault");

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Authenticator(gateway, token).AuthenticateAsync(TestContext.Current.CancellationToken));
        AssertDenied("internal_error", 503, await DecideAsync(gateway, token));
    }

    // OPS-6: once loaded, an identity provider that fails keeps its cached keys, so nothing throws.
    [Fact]
    public async Task IdentityProviderFailingAfterLoadStillAllows()
    {
        await using var gateway = new TestGateway(_idp);
        await gateway.LoadAllAsync();
        _idp.Unreachable = true;
        var claims = TestTokens.Claims(_idp.DiscoveryIssuer, gateway.Time.Now);
        claims["scp"] = "api.read";

        var decision = await DecideAsync(gateway, TestTokens.Sign(_key, claims));

        Assert.True(decision.IsAllowed);
    }

    private static BearerCallerAuthenticator Authenticator(TestGateway gateway, string? token)
    {
        var headers = new HeaderDictionary();
        if (token is not null)
        {
            headers["Authorization"] = "Bearer " + token;
        }

        return new BearerCallerAuthenticator(gateway.Validator, headers);
    }

    private static Task<Decision> DecideAsync(TestGateway gateway, string? token)
    {
        var engine = new DecisionEngine(gateway.Policy);
        var request = new DecisionRequest { Host = "gateway.example.test", Method = "GET", Path = "/api/items" };
        return engine.DecideAsync(request, Authenticator(gateway, token), TestContext.Current.CancellationToken);
    }

    private static JsonObject WithExpiry(JsonObject claims, DateTimeOffset expires)
    {
        var copy = (JsonObject)claims.DeepClone();
        copy["nbf"] = expires.AddMinutes(-10).ToUnixTimeSeconds();
        copy["exp"] = expires.ToUnixTimeSeconds();
        return copy;
    }

    private static void AssertDenied(string reason, int status, Decision decision)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(reason, decision.Reason);
        Assert.Equal(status, decision.StatusCode);
    }
}
