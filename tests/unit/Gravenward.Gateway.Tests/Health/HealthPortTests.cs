using System.Net;
using System.Net.Sockets;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.Tests.Health;

// T08: OPS-2 the health endpoints answer only on the health port, with the real host and Kestrel.
public sealed class HealthPortTests : IDisposable
{
    private const string _authority = "https://idp.example.test/realms/x";
    private const string _noRoutePattern = """\A\{"error":"no_route","request_id":"[0-9A-HJKMNP-TV-Z]{26}"\}\z""";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        $$"""
        version: 1
        issuers:
          - name: idp
            authority: {{_authority}}
            audiences: [{{TestTokens.Audience}}]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """,
        "test-policy.yaml");

    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(10);

    private readonly TestKey _key = TestKey.Rsa("k1");
    private readonly HttpClient _client = new(new SocketsHttpHandler { UseProxy = false }) { Timeout = _timeout };

    public void Dispose()
    {
        _client.Dispose();
        _key.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task HealthPathsAreServedOnlyOnTheHealthPort()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var idp = new FakeIdentityProvider("idp", _authority, _key);
        var (main, health) = FreeLoopbackPorts();
        await using var app = Build(idp, main, health);
        await app.StartAsync(cancellationToken);

        var live = await GetAsync(health, "/healthz/live");
        Assert.Equal(HttpStatusCode.OK, live.Status);
        Assert.Equal("""{"status":"live"}""", live.Body);
        Assert.Equal("application/json; charset=utf-8", live.ContentType);

        Assert.True(await WaitUntilReadyAsync(health), "the gateway did not become ready");

        foreach (var path in new[] { "/healthz/live", "/healthz/ready" })
        {
            var onMain = await GetAsync(main, path);
            Assert.Equal(HttpStatusCode.NotFound, onMain.Status);
            Assert.Matches(_noRoutePattern, onMain.Body);
        }

        // The Host header is the caller's to choose, so it must not reach the health endpoints.
        using var spoofed = new HttpRequestMessage(HttpMethod.Get, Url(main, "/healthz/live"));
        spoofed.Headers.Host = $"127.0.0.1:{health}";
        using var spoofedResponse = await _client.SendAsync(spoofed, cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, spoofedResponse.StatusCode);

        var unknown = await GetAsync(health, "/api/items");
        Assert.Equal(HttpStatusCode.NotFound, unknown.Status);
        Assert.Matches(_noRoutePattern, unknown.Body);

        await app.StopAsync(cancellationToken);
    }

    [Fact]
    public async Task UnreachableIssuerIsLiveButNotReady()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var idp = new FakeIdentityProvider("idp", _authority, _key) { Unreachable = true };
        var (main, health) = FreeLoopbackPorts();
        await using var app = Build(idp, main, health);
        await app.StartAsync(cancellationToken);

        var live = await GetAsync(health, "/healthz/live");
        var ready = await GetAsync(health, "/healthz/ready");

        Assert.Equal(HttpStatusCode.OK, live.Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.Status);
        Assert.Equal("""{"status":"not_ready"}""", ready.Body);

        await app.StopAsync(cancellationToken);
    }

    private static WebApplication Build(FakeIdentityProvider idp, int mainPort, int healthPort)
    {
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, mainPort),
            new IPEndPoint(IPAddress.Loopback, healthPort),
            []);
        IssuerDocumentRetrieverFactory retrievers = _ => idp;
        return GatewayHost.Build(_policy, settings, services => services.AddSingleton(retrievers));
    }

    // Bound together so the two differ; released just before the gateway binds them.
    private static (int Main, int Health) FreeLoopbackPorts()
    {
        using var first = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var second = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        second.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return (((IPEndPoint)first.LocalEndPoint!).Port, ((IPEndPoint)second.LocalEndPoint!).Port);
    }

    private static Uri Url(int port, string path) => new($"http://127.0.0.1:{port}{path}");

    private async Task<(HttpStatusCode Status, string Body, string? ContentType)> GetAsync(int port, string path)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var response = await _client.GetAsync(Url(port, path), cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        return (response.StatusCode, body, response.Content.Headers.ContentType?.ToString());
    }

    private async Task<bool> WaitUntilReadyAsync(int healthPort)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (DateTime.UtcNow < deadline)
        {
            if ((await GetAsync(healthPort, "/healthz/ready")).Status == HttpStatusCode.OK)
            {
                return true;
            }

            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        return false;
    }
}
