using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: IDN-11 issuer selection by the discovery document's issuer value.
public sealed class IssuerSelectionTests : IDisposable
{
    private readonly TestKey _keyA = TestKey.Rsa("key-a");
    private readonly TestKey _keyB = TestKey.Rsa("key-b");

    public void Dispose()
    {
        _keyA.Dispose();
        _keyB.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task TokenFromIssuerAIsNeverCheckedWithIssuerBKeys()
    {
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA);
        var b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", _keyB);
        await using var gateway = new TestGateway(a, b);
        await gateway.LoadAllAsync();
        var (discoveryB, keysB) = (b.DiscoveryFetches, b.KeyFetches);

        var claimsForA = TestTokens.Claims(a.DiscoveryIssuer, gateway.Time.Now);
        var check = await gateway.ValidateAsync(TestTokens.Sign(_keyB, claimsForA));

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Equal("a", check.IssuerName);
        Assert.Equal(discoveryB, b.DiscoveryFetches);
        Assert.Equal(keysB, b.KeyFetches);

        // The same key does work for the issuer it belongs to.
        var claimsForB = TestTokens.Claims(b.DiscoveryIssuer, gateway.Time.Now);
        TokenAssert.Accepted("b", await gateway.ValidateAsync(TestTokens.Sign(_keyB, claimsForB)));
    }

    [Fact]
    public async Task UnknownIssGivesWrongIssuer()
    {
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA);
        var b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", _keyB);
        await using var gateway = new TestGateway(a, b);
        await gateway.LoadAllAsync();

        var claims = TestTokens.Claims("https://unknown.example.test/realms/x", gateway.Time.Now);
        var check = await gateway.ValidateAsync(TestTokens.Sign(_keyA, claims));

        TokenAssert.Rejected(TokenReasons.WrongIssuer, check);
        Assert.Null(check.IssuerName);
    }

    [Fact]
    public async Task UnknownIssWhileAnIssuerIsStillLoadingGivesIssuerUnavailable()
    {
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA) { Unreachable = true };
        var b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", _keyB);
        await using var gateway = new TestGateway(a, b);
        await gateway.LoadAllAsync();
        Assert.False(gateway.State("a").IsLoaded);
        Assert.True(gateway.State("b").IsLoaded);

        var unknown = TestTokens.Claims("https://unknown.example.test/realms/x", gateway.Time.Now);
        TokenAssert.Rejected(TokenReasons.IssuerUnavailable, await gateway.ValidateAsync(TestTokens.Sign(_keyA, unknown)));

        // OPS-6: the issuer that did load keeps working.
        var claimsForB = TestTokens.Claims(b.DiscoveryIssuer, gateway.Time.Now);
        TokenAssert.Accepted("b", await gateway.ValidateAsync(TestTokens.Sign(_keyB, claimsForB)));
    }

    [Theory]
    [InlineData("https://a.example.test/realms/x/")]
    [InlineData("https://A.example.test/realms/x")]
    [InlineData("https://a.example.test/realms/X")]
    [InlineData("http://a.example.test/realms/x")]
    [InlineData(" https://a.example.test/realms/x")]
    public async Task IssIsComparedAsAnExactString(string iss)
    {
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA);
        await using var gateway = new TestGateway(a);
        await gateway.LoadAllAsync();

        var check = await gateway.ValidateAsync(TestTokens.Sign(_keyA, TestTokens.Claims(iss, gateway.Time.Now)));

        TokenAssert.Rejected(TokenReasons.WrongIssuer, check);
    }

    // IDN-9: v1.0 tokens carry the sts.windows.net issuer, not the authority URL.
    [Fact]
    public async Task EntraV1IssuerIsMatchedByTheDiscoveryValueNotTheAuthority()
    {
        const string authority = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555";
        const string stsIssuer = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/";
        var entra = new FakeIdentityProvider("entra", authority, stsIssuer, _keyA);
        await using var gateway = new TestGateway(entra);
        await gateway.LoadAllAsync();

        Assert.Equal(authority + "/.well-known/openid-configuration", entra.LastDiscoveryAddress);
        Assert.Equal(stsIssuer, gateway.State("entra").DiscoveryIssuer);
        var v1 = await gateway.ValidateAsync(TestTokens.Sign(_keyA, TestTokens.Claims(stsIssuer, gateway.Time.Now)));
        TokenAssert.Accepted("entra", v1);

        var byAuthority = await gateway.ValidateAsync(TestTokens.Sign(_keyA, TestTokens.Claims(authority, gateway.Time.Now)));
        TokenAssert.Rejected(TokenReasons.WrongIssuer, byAuthority);
    }

    [Fact]
    public async Task EntraV2AuthorityGivesTheV2DiscoveryAddress()
    {
        const string authority = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
        var entra = new FakeIdentityProvider("entra", authority, _keyA);
        await using var gateway = new TestGateway(entra);
        await gateway.LoadAllAsync();

        Assert.Equal(authority + "/.well-known/openid-configuration", entra.LastDiscoveryAddress);
        TokenAssert.Accepted("entra", await gateway.ValidateAsync(TestTokens.Sign(_keyA, TestTokens.Claims(authority, gateway.Time.Now))));
    }

    [Fact]
    public async Task SameDiscoveryIssuerTwiceIsAConflict()
    {
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA);
        var b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", _keyB);
        await using var gateway = new TestGateway(a, b);

        Assert.Null(gateway.Registry.TryMarkLoaded(gateway.State("a"), "https://shared.example.test"));
        var conflict = gateway.Registry.TryMarkLoaded(gateway.State("b"), "https://shared.example.test");

        Assert.Equal("issuers 'a' and 'b' have the same discovery issuer value", conflict);
        Assert.True(gateway.State("a").IsLoaded);
        Assert.False(gateway.State("b").IsLoaded);
        Assert.False(gateway.Registry.AllLoaded);
    }

    [Fact]
    public async Task SameDiscoveryIssuerTwiceStopsTheGateway()
    {
        const string shared = "https://shared.example.test/realms/x";
        var a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", shared, _keyA);
        var b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", shared, _keyB);
        await using var gateway = new TestGateway(a, b);
        var cancellationToken = TestContext.Current.CancellationToken;

        Assert.Equal(IssuerLoadResult.Loaded, await gateway.Loader.TryLoadOnceAsync(gateway.State("a"), cancellationToken));
        Assert.False(gateway.Lifetime.StopRequested);
        Assert.Equal(IssuerLoadResult.Conflict, await gateway.Loader.TryLoadOnceAsync(gateway.State("b"), cancellationToken));

        Assert.True(gateway.Lifetime.StopRequested);
        Assert.Equal(1, gateway.ExitCode);
        var conflict = Assert.Single(gateway.Error.Records);
        Assert.Equal(LogLevel.Critical, conflict.Level);
        Assert.Equal("issuers 'a' and 'b' have the same discovery issuer value", conflict.Message);
    }
}
