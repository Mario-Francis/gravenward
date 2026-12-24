using System.Net;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.Tests.Telemetry;

// T16, TEL-2 through the real host: the health port's requests are not main-port requests, so they are not counted.
public sealed class HealthTelemetryTests : IDisposable
{
    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend.invalid:8080
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
        """,
        "test-policy.yaml");

    private readonly TempAuditFolder _audit = new();

    public void Dispose()
    {
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task HealthPortRequestsAreNotCounted()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await LoopbackHost.StartAsync(
            2,
            ports => GatewayHost.Build(_policy, new GatewaySettings(
                GatewaySettings.DefaultClockSkewSeconds,
                allowHttpIssuers: false,
                new IPEndPoint(IPAddress.Loopback, ports[0]),
                new IPEndPoint(IPAddress.Loopback, ports[1]),
                [],
                _audit.Folder)),
            cancellationToken);
        var meter = host.App.Services.GetRequiredService<GatewayMetrics>().Meter;
        using var instruments = new InstrumentRecorder(meter);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };

        var health = new Uri($"http://127.0.0.1:{host.Ports[1]}/healthz/live");
        using (var live = await client.GetAsync(health, cancellationToken))
        {
            Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        }

        var nowhere = new Uri($"http://127.0.0.1:{host.Ports[0]}/nowhere");
        using (var main = await client.GetAsync(nowhere, cancellationToken))
        {
            Assert.Equal(HttpStatusCode.NotFound, main.StatusCode);
        }

        // The outcome is recorded once the response has ended, which the client can see first.
        await Eventually.TrueAsync(
            () => instruments.Of(GatewayMetrics.RequestsName).Count > 0, () => "the main-port request was not counted");
        var counted = Assert.Single(instruments.Of(GatewayMetrics.RequestsName));
        Assert.Equal("gravenward.decision=deny,gravenward.reason=no_route", counted.TagText);
    }
}
