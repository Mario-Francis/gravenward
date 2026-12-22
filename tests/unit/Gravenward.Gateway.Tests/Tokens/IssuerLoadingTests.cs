using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: OPS-6 loading at startup, retries, and refresh failures after the first load (TEL-2).
public sealed class IssuerLoadingTests : IDisposable
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(10);

    private readonly TestKey _keyA = TestKey.Rsa("key-a");
    private readonly TestKey _keyB = TestKey.Rsa("key-b");
    private readonly FakeIdentityProvider _a;
    private readonly FakeIdentityProvider _b;

    public IssuerLoadingTests()
    {
        _a = new FakeIdentityProvider("a", "https://a.example.test/realms/x", _keyA);
        _b = new FakeIdentityProvider("b", "https://b.example.test/realms/x", _keyB);
    }

    public void Dispose()
    {
        _keyA.Dispose();
        _keyB.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task IssuerBlockedAtStartupIsRetriedWhileTheOtherWorks()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _a.Unreachable = true;
        await using var gateway = new TestGateway(_a, _b);
        using var metrics = new MetricRecorder(gateway.Meter);

        await gateway.Loader.StartAsync(cancellationToken);
        await gateway.State("b").WhenLoaded.WaitAsync(_timeout, cancellationToken);
        await WaitUntilAsync(() => _a.FailedFetches >= 3);

        // Readiness (OPS-2) waits for every issuer; only tokens that select the missing one get 503.
        Assert.False(gateway.State("a").IsLoaded);
        Assert.False(gateway.Registry.AllLoaded);
        TokenAssert.Rejected(TokenReasons.IssuerUnavailable, await gateway.ValidateAsync(TokenFor(_keyA, _a, gateway)));
        TokenAssert.Accepted("b", await gateway.ValidateAsync(TokenFor(_keyB, _b, gateway)));

        _a.Unreachable = false;
        await gateway.State("a").WhenLoaded.WaitAsync(_timeout, cancellationToken);

        Assert.True(gateway.Registry.AllLoaded);
        TokenAssert.Accepted("a", await gateway.ValidateAsync(TokenFor(_keyA, _a, gateway)));
        Assert.Equal(0, metrics.RefreshFailures("a"));
        Assert.Equal(0, gateway.State("a").RefreshFailures);

        var attempts = gateway.RetryAttempts;
        Assert.True(attempts.Count >= 3);
        for (var i = 0; i < attempts.Count; i++)
        {
            Assert.Equal(i + 1, attempts[i]);
        }

        await gateway.Loader.StopAsync(cancellationToken);
    }

    [Fact]
    public async Task IssuerBlockedAfterLoadingKeepsItsCachedKeys()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = new TestGateway(_a, _b);
        using var metrics = new MetricRecorder(gateway.Meter);
        await gateway.LoadAllAsync();
        Assert.True(gateway.Registry.AllLoaded);

        _a.Unreachable = true;
        var refreshed = await gateway.State("a").RefreshAsync(cancellationToken);

        Assert.Null(refreshed);
        Assert.True(_a.FailedFetches >= 1);
        Assert.True(gateway.State("a").IsLoaded);
        Assert.True(gateway.Registry.AllLoaded);
        Assert.Equal(1, metrics.RefreshFailures("a"));
        Assert.Equal(1, gateway.State("a").RefreshFailures);
        Assert.Equal(0, metrics.RefreshFailures("b"));
        TokenAssert.Accepted("a", await gateway.ValidateAsync(TokenFor(_keyA, _a, gateway)));
    }

    [Fact]
    public async Task UnknownKidWhileTheIssuerIsBlockedStillGivesInvalidToken()
    {
        await using var gateway = new TestGateway(_a);
        using var metrics = new MetricRecorder(gateway.Meter);
        using var unknown = TestKey.Rsa("unknown");
        await gateway.LoadAllAsync();
        _a.Unreachable = true;

        var check = await gateway.ValidateAsync(TokenFor(unknown, _a, gateway));

        TokenAssert.Rejected(TokenReasons.InvalidToken, check);
        Assert.Equal(1, metrics.RefreshFailures("a"));
        TokenAssert.Accepted("a", await gateway.ValidateAsync(TokenFor(_keyA, _a, gateway)));
    }

    [Fact]
    public async Task DocumentWithoutKeysIsAFailedLoad()
    {
        var empty = new FakeIdentityProvider("empty", "https://empty.example.test/realms/x");
        await using var gateway = new TestGateway(empty);

        var result = await gateway.Loader.TryLoadOnceAsync(gateway.State("empty"), TestContext.Current.CancellationToken);

        Assert.Equal(IssuerLoadResult.Failed, result);
        Assert.False(gateway.State("empty").IsLoaded);
        Assert.False(gateway.Registry.AllLoaded);
    }

    [Fact]
    public async Task NoIssuersMeansReady()
    {
        await using var gateway = new TestGateway();
        using var key = TestKey.Rsa("k");

        Assert.True(gateway.Registry.AllLoaded);
        var check = await gateway.ValidateAsync(TestTokens.Sign(key, TestTokens.Claims("https://any.example.test", gateway.Time.Now)));
        TokenAssert.Rejected(TokenReasons.WrongIssuer, check);
    }

    [Fact]
    public async Task StopEndsLoadsThatAreStillRetrying()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _a.Unreachable = true;
        await using var gateway = new TestGateway(_a);

        await gateway.Loader.StartAsync(cancellationToken);
        await WaitUntilAsync(() => _a.FailedFetches >= 1);
        await gateway.Loader.StopAsync(cancellationToken);
        var failures = _a.FailedFetches;
        await Task.Delay(TimeSpan.FromMilliseconds(50), cancellationToken);

        Assert.Equal(failures, _a.FailedFetches);
        Assert.False(gateway.State("a").IsLoaded);
    }

    private static string TokenFor(TestKey key, FakeIdentityProvider issuer, TestGateway gateway) =>
        TestTokens.Sign(key, TestTokens.Claims(issuer.DiscoveryIssuer, gateway.Time.Now));

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var deadline = DateTime.UtcNow + _timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "condition not met in time");
            await Task.Delay(TimeSpan.FromMilliseconds(5), cancellationToken);
        }
    }
}
