using System.Text;
using Gravenward.Gateway.Health;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Gravenward.Gateway.Tests.Health;

// T08: OPS-2 health endpoints, and OPS-6 readiness (deferred from T07): false until every issuer has loaded once, and
// still true after a later refresh failure.
public sealed class HealthEndpointsTests : IDisposable
{
    private readonly TestKey _keyA = TestKey.Rsa("key-a");
    private readonly TestKey _keyB = TestKey.Rsa("key-b");
    private readonly FakeIdentityProvider _a;
    private readonly FakeIdentityProvider _b;

    public HealthEndpointsTests()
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
    public async Task LiveIsAlwaysOk()
    {
        _a.Unreachable = true;
        await using var gateway = new TestGateway(_a);

        var (status, body) = await GetAsync(Endpoints(gateway), "/healthz/live");

        Assert.Equal(200, status);
        Assert.Equal("""{"status":"live"}""", body);
    }

    [Fact]
    public async Task ReadyWaitsForEveryIssuerAndSurvivesLaterRefreshFailures()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _b.Unreachable = true;
        await using var gateway = new TestGateway(_a, _b);
        var endpoints = Endpoints(gateway);

        AssertNotReady(await GetAsync(endpoints, "/healthz/ready"));

        await gateway.LoadAllAsync();
        Assert.True(gateway.State("a").IsLoaded);
        AssertNotReady(await GetAsync(endpoints, "/healthz/ready"));

        _b.Unreachable = false;
        await gateway.LoadAllAsync();
        AssertReady(await GetAsync(endpoints, "/healthz/ready"));

        _a.Unreachable = true;
        _b.Unreachable = true;
        Assert.Null(await gateway.State("a").RefreshAsync(cancellationToken));
        Assert.Null(await gateway.State("b").RefreshAsync(cancellationToken));
        Assert.True(gateway.State("a").RefreshFailures >= 1);
        Assert.True(gateway.State("b").RefreshFailures >= 1);
        AssertReady(await GetAsync(endpoints, "/healthz/ready"));
    }

    [Fact]
    public async Task NoIssuersIsReady()
    {
        await using var gateway = new TestGateway();

        AssertReady(await GetAsync(Endpoints(gateway), "/healthz/ready"));
    }

    [Fact]
    public async Task AnyCheckThatFailsOrThrowsIsNotReady()
    {
        var requestIds = new RequestIdGenerator(new FakeTime());
        var passing = new FixedCheck(ready: true);

        AssertReady(await GetAsync(new HealthEndpoints([passing, passing], requestIds), "/healthz/ready"));
        AssertNotReady(await GetAsync(new HealthEndpoints([passing, new FixedCheck(ready: false)], requestIds), "/healthz/ready"));
        AssertNotReady(await GetAsync(new HealthEndpoints([new ThrowingCheck(), passing], requestIds), "/healthz/ready"));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/healthz")]
    [InlineData("/healthz/live/")]
    [InlineData("/HEALTHZ/LIVE")]
    [InlineData("/healthz/ready/x")]
    [InlineData("/api/records")]
    public async Task OtherPathsOnTheHealthPortAreNoRoute(string path)
    {
        await using var gateway = new TestGateway(_a);

        var (status, body) = await GetAsync(Endpoints(gateway), path);

        Assert.Equal(404, status);
        Assert.Matches("""\A\{"error":"no_route","request_id":"[0-9A-HJKMNP-TV-Z]{26}"\}\z""", body);
    }

    [Fact]
    public async Task HealthRequestsAcceptNoBody()
    {
        await using var gateway = new TestGateway(_a);
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.Path = "/healthz/live";
        using var responseBody = new MemoryStream();
        context.Response.Body = responseBody;
        var bodySize = new BodySizeFeature();
        context.Features.Set<IHttpMaxRequestBodySizeFeature>(bodySize);

        await Endpoints(gateway).HandleAsync(context);

        Assert.Equal(0L, bodySize.MaxRequestBodySize);
    }

    [Fact]
    public async Task ReadOnlyBodyLimitIsLeftAlone()
    {
        await using var gateway = new TestGateway(_a);
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Path = "/healthz/live";
        using var responseBody = new MemoryStream();
        context.Response.Body = responseBody;
        var bodySize = new BodySizeFeature { MaxRequestBodySize = 1024, IsReadOnly = true };
        context.Features.Set<IHttpMaxRequestBodySizeFeature>(bodySize);

        await Endpoints(gateway).HandleAsync(context);

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal(1024L, bodySize.MaxRequestBodySize);
    }

    [Theory]
    [InlineData(8081, 8081, true)]
    [InlineData(8080, 8081, false)]
    [InlineData(0, 8081, false)]
    public void HealthRequestsAreToldApartByLocalPort(int localPort, int healthPort, bool expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.LocalPort = localPort;

        Assert.Equal(expected, HealthEndpoints.IsHealthConnection(context.Connection, healthPort));
    }

    private static HealthEndpoints Endpoints(TestGateway gateway) =>
        new([new IssuerReadinessCheck(gateway.Registry)], new RequestIdGenerator(gateway.Time));

    private static async Task<(int Status, string Body)> GetAsync(HealthEndpoints endpoints, string path)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Path = path;
        using var body = new MemoryStream();
        context.Response.Body = body;

        await endpoints.HandleAsync(context);

        Assert.Equal("application/json; charset=utf-8", context.Response.ContentType);
        return (context.Response.StatusCode, Encoding.UTF8.GetString(body.ToArray()));
    }

    private static void AssertReady((int Status, string Body) response)
    {
        Assert.Equal(200, response.Status);
        Assert.Equal("""{"status":"ready"}""", response.Body);
    }

    private static void AssertNotReady((int Status, string Body) response)
    {
        Assert.Equal(503, response.Status);
        Assert.Equal("""{"status":"not_ready"}""", response.Body);
    }

    private sealed class BodySizeFeature : IHttpMaxRequestBodySizeFeature
    {
        private long? _maxRequestBodySize;

        public bool IsReadOnly { get; init; }

        public long? MaxRequestBodySize
        {
            get => _maxRequestBodySize;
            set
            {
                if (IsReadOnly)
                {
                    throw new InvalidOperationException("The request body has started.");
                }

                _maxRequestBodySize = value;
            }
        }
    }

    private sealed class FixedCheck : IReadinessCheck
    {
        private readonly bool _ready;

        public FixedCheck(bool ready)
        {
            _ready = ready;
        }

        public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(_ready);
    }

    private sealed class ThrowingCheck : IReadinessCheck
    {
        public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken) =>
            throw new IOException("the audit folder is not writable");
    }
}
