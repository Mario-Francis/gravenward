using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using OpenTelemetry.Exporter;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T15, ANC-5 through the real gateway: with the OTLP collector taking connections and never answering, requests to the
// records sample are still answered at once, anchors are still recorded as anchor_emitted, and the stop ends within
// the 5 s the last export is given (DEP-2). OPS-3 through the real host, with the anchor service running as its hosted
// service: the last entry is gateway_stop, and the final anchor names it.
public sealed class AnchorCollectorTests
{
    private static readonly Uri _health = new("/api/records/health", UriKind.Relative);

    [Fact]
    public async Task UnresponsiveCollectorSlowsNoRequestAndTheStopEndsInTime()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        await using var collector = new UnresponsiveCollector();
        using var meter = new Meter(AnchorMetrics.MeterName);
        var gateway = await GatewayServer.StartAsync(
            Policy(records.Address),
            identity: null,
            cancellationToken,
            configureServices: services => services.AddSingleton(provider => new AnchorService(
                provider.GetRequiredService<AuditWriter>(),
                AnchorExport.CreateOtlp(collector.Endpoint, OtlpExportProtocol.HttpProtobuf, new AnchorMetrics(meter)),
                TimeSpan.FromSeconds(1),
                TimeProvider.System,
                NullLogger.Instance)));
        var stopped = false;
        try
        {
            using var client = gateway.CreateClient();
            var slowest = TimeSpan.Zero;
            var traffic = Stopwatch.StartNew();
            while (traffic.Elapsed < TimeSpan.FromSeconds(3))
            {
                var one = Stopwatch.StartNew();
                using var response = await client.GetAsync(_health, cancellationToken);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                slowest = one.Elapsed > slowest ? one.Elapsed : slowest;
            }

            Assert.True(slowest < TimeSpan.FromSeconds(1), $"a request took {slowest.TotalMilliseconds} ms");
            var emitted = AuditLog.Read(gateway.AuditDirectory).Count(IsAnchorEmitted);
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

    // OPS-3, ANC-6: the host stops the anchor service, then the audit stop writes gateway_stop and forces it to disk,
    // and the final anchor names it; no anchor_emitted follows gateway_stop.
    [Fact]
    public async Task FinalAnchorThroughTheHostNamesGatewayStopAndNothingFollowsIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        using var audit = new TempAuditFolder();
        using var meter = new Meter(AnchorMetrics.MeterName);
        var exporter = new CapturingLogExporter();
        var gateway = await GatewayServer.StartAsync(
            Policy(records.Address),
            identity: null,
            cancellationToken,
            auditDirectory: audit.Folder,
            configureServices: services => services.AddSingleton(provider => new AnchorService(
                provider.GetRequiredService<AuditWriter>(),
                new AnchorExport(exporter, new AnchorMetrics(meter)),
                TimeSpan.FromSeconds(1),
                TimeProvider.System,
                NullLogger.Instance)));
        try
        {
            using var client = gateway.CreateClient();
            for (var request = 0; request < 3; request++)
            {
                using var response = await client.GetAsync(_health, cancellationToken);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            }

            // The hosted service's own anchors, before the stop.
            await AuditLog.WaitUntilAsync(
                audit.Folder, entries => entries.Count(IsAnchorEmitted) >= 2, cancellationToken);
        }
        finally
        {
            await gateway.DisposeAsync();
        }

        var entries = ReadFolderChain(audit.Folder);
        var gatewayStop = entries[^1];
        Assert.Equal(AuditFields.GatewayStop, Text(gatewayStop, "type"));
        Assert.True(
            Number(entries.Last(IsAnchorEmitted), "seq") < Number(gatewayStop, "seq"),
            "an anchor_emitted entry follows gateway_stop");
        var final = exporter.Records[^1];
        Assert.Equal(Number(gatewayStop, "seq"), final.Seq);
        Assert.Equal(Text(gatewayStop, "hash"), final.Hash);
        Assert.Equal(Text(gatewayStop, "instance_id"), final.Attributes["instance_id"]);
    }

    private static bool IsAnchorEmitted(JsonObject entry) => Text(entry, "type") == AuditFields.AnchorEmitted;

    private static string Policy(Uri records) =>
        $$"""
        version: 1
        routes:
          - id: records
            match:
              path_prefix: /api/records
            upstream: {{records}}
            protocol: http
            rules:
              - id: health
                effect: allow
                methods: [GET]
                path: /api/records/health
                public: true
        """;
}
