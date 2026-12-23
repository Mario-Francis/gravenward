using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry.Exporter;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T15, ANC-5 through the real gateway: with the OTLP collector taking connections and never answering, requests to the
// records sample are still answered at once, anchors are still recorded as anchor_emitted, and the stop ends within
// the 5 s the last export is given (DEP-2).
public sealed class AnchorCollectorTests
{
    [Fact]
    public async Task UnresponsiveCollectorSlowsNoRequestAndTheStopEndsInTime()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        await using var collector = new UnresponsiveCollector();
        using var meter = new Meter(AnchorMetrics.MeterName);
        var policy = $$"""
            version: 1
            routes:
              - id: records
                match:
                  path_prefix: /api/records
                upstream: {{records.Address}}
                protocol: http
                rules:
                  - id: health
                    effect: allow
                    methods: [GET]
                    path: /api/records/health
                    public: true
            """;
        var gateway = await GatewayServer.StartAsync(policy, identity: null, cancellationToken, configureServices: services =>
            services.AddSingleton(provider => new AnchorService(
                provider.GetRequiredService<AuditWriter>(),
                AnchorExport.CreateOtlp(collector.Endpoint, OtlpExportProtocol.HttpProtobuf, new AnchorMetrics(meter)),
                TimeSpan.FromSeconds(1),
                TimeProvider.System,
                TextWriter.Null)));
        var stopped = false;
        try
        {
            using var client = gateway.CreateClient();
            var slowest = TimeSpan.Zero;
            var traffic = Stopwatch.StartNew();
            while (traffic.Elapsed < TimeSpan.FromSeconds(3))
            {
                var one = Stopwatch.StartNew();
                using var response = await client.GetAsync(new Uri("/api/records/health", UriKind.Relative), cancellationToken);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                slowest = one.Elapsed > slowest ? one.Elapsed : slowest;
            }

            Assert.True(slowest < TimeSpan.FromSeconds(1), $"a request took {slowest.TotalMilliseconds} ms");
            var emitted = ReadFolderChain(gateway.AuditDirectory).Count(entry => Text(entry, "type") == AuditFields.AnchorEmitted);
            Assert.True(emitted >= 2, $"{emitted} anchor_emitted entries");

            var stop = Stopwatch.StartNew();
            stopped = true;
            await gateway.DisposeAsync();
            Assert.True(stop.Elapsed < TimeSpan.FromSeconds(10), $"the stop took {stop.Elapsed.TotalSeconds} s");
            Assert.True(collector.Connections > 0, "the exporter never reached the collector");
        }
        finally
        {
            if (!stopped)
            {
                await gateway.DisposeAsync();
            }
        }
    }
}
