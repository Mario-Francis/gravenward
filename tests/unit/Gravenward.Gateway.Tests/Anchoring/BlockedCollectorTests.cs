using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OpenTelemetry.Exporter;
using TestLog = Gravenward.Audit.Tests.Support.TestLog;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.Tests.Anchoring;

// T15, ANC-5 with the real OTLP exporter: a collector that takes connections and never answers holds up neither the
// entries the requests wait for nor the stop beyond the 5 s the last export is given, and anchor_emitted entries are
// still written; a collector that cannot be reached is counted as an export failure (TEL-2).
public sealed class BlockedCollectorTests
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan _traffic = TimeSpan.FromSeconds(3);

    [Fact]
    public async Task UnresponsiveCollectorHoldsUpNeitherEntriesNorTheStop()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var collector = new UnresponsiveCollector();
        using var audit = new TempAuditFolder();
        using var log = new TestLog();
        using var meter = new Meter(AnchorMetrics.MeterName);
        await using var writer = new AuditWriter(Options(audit.Folder, log));
        using var inFlight = new InFlightRequests();
        using var anchors = new AnchorService(
            writer,
            AnchorExport.CreateOtlp(collector.Endpoint, OtlpExportProtocol.HttpProtobuf, new AnchorMetrics(meter)),
            TimeSpan.FromSeconds(1),
            TimeProvider.System,
            log);
        var startup = new AuditStartup(writer, inFlight, log, anchors);
        await startup.StartAsync(cancellationToken);
        await anchors.StartAsync(cancellationToken);
        Assert.Equal(AuditWriterStatus.Ready, (await writer.Started.WaitAsync(_timeout, cancellationToken)).Status);

        // Requests wait for their entries (AUD-9); none waits on the collector while anchors go out every second.
        var slowest = TimeSpan.Zero;
        var traffic = Stopwatch.StartNew();
        while (traffic.Elapsed < _traffic)
        {
            var one = Stopwatch.StartNew();
            var result = await writer.AppendAsync(
                new JsonObject { [AuditFields.Type] = "decision" }, cancellationToken);
            Assert.True(result.IsWritten, $"an entry was not written: {result.Status}");
            slowest = one.Elapsed > slowest ? one.Elapsed : slowest;
            await Task.Delay(10, cancellationToken);
        }

        Assert.True(slowest < TimeSpan.FromSeconds(1), $"an entry took {slowest.TotalMilliseconds} ms");
        var emitted = ReadFolderChain(audit.Folder).Count(entry => Text(entry, "type") == AuditFields.AnchorEmitted);
        Assert.True(emitted >= 2, $"{emitted} anchor_emitted entries");

        var stop = Stopwatch.StartNew();
        await anchors.StopAsync(cancellationToken);
        await startup.StoppingAsync(cancellationToken);
        await startup.StopAsync(cancellationToken);
        stop.Stop();

        // The 5 s for the export, and a little for the writer's own stop.
        Assert.True(stop.Elapsed < TimeSpan.FromSeconds(8), $"the stop took {stop.Elapsed.TotalSeconds} s");
        Assert.True(collector.Connections > 0, "the exporter never reached the collector");
        Assert.Contains(
            "the last anchors may not have been exported within 5 s of the stop (ANC-5)",
            log.ToString(),
            StringComparison.Ordinal);
        Assert.Equal(AuditFields.GatewayStop, Text(ReadFolderChain(audit.Folder)[^1], "type"));
    }

    [Fact]
    public async Task CollectorThatRefusesConnectionsIsAnExportFailure()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var audit = new TempAuditFolder();
        using var meter = new Meter(AnchorMetrics.MeterName);
        var metrics = new AnchorMetrics(meter);
        await using var writer = new AuditWriter(Options(audit.Folder, NullLogger.Instance));
        using var export = AnchorExport.CreateOtlp(ClosedPortEndpoint(), OtlpExportProtocol.HttpProtobuf, metrics);
        writer.Start();
        Assert.Equal(AuditWriterStatus.Ready, (await writer.Started.WaitAsync(_timeout, cancellationToken)).Status);

        Assert.True(export.Emit(writer.LastSynced!));
        export.ForceFlush(_timeout);

        // The flush can end before the failed export is counted.
        await Eventually.TrueAsync(
            () => metrics.ExportFailures == 1, () => $"{metrics.ExportFailures} export failures");
    }

    private static AuditWriterOptions Options(string folder, ILogger log) => new()
    {
        Folder = folder,
        GatewayStart = new AuditGatewayStart(
            "1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", AnchorHarness.PolicyHash, allowHttpIssuers: false),
        Logger = log,
    };

    // A port nothing listens on: bound, then released.
    private static Uri ClosedPortEndpoint()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return new Uri($"http://127.0.0.1:{((IPEndPoint)socket.LocalEndPoint!).Port}");
    }
}
