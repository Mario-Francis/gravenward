using System.Net;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Exporter;
using static Gravenward.Audit.Tests.Support.AuditChain;
using TestLog = Gravenward.Audit.Tests.Support.TestLog;
using TimerTime = Gravenward.Audit.Tests.Support.FakeTime;

namespace Gravenward.Gateway.Tests.Anchoring;

// T15: ANC-1 to ANC-6. Anchors at startup once gateway_start is on disk, at each interval, after 10,000 synced entries
// and at the stop, where the final one names gateway_stop and nothing follows it; each new anchor recorded as
// anchor_emitted, the last anchor emitted again without one when nothing else was written; never an entry that is not
// on disk yet; the record's event name, attributes and resource; failed exports counted; an anchor dropped from a full
// export queue counted and not recorded as anchor_emitted, and a dropped startup anchor tried again once an interval;
// an anchor_emitted write that hangs holding up no tick, one that fails tried again, and one under way at the stop
// still written; and anchoring off, and said to be, without an OTLP endpoint.
public sealed class AnchorServiceTests
{
    private const string _anchorEmittedMembers =
        "anchor_hash,anchor_seq,anchor_ts,hash,instance_id,prev_hash,seq,ts,type,v";

    private const string _anchorEmitted = "anchor_emitted";
    private const string _dropLine =
        "an anchor was dropped: the export queue is full or the export has stopped (ANC-5)";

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

    [Fact]
    public async Task StartupAnchorNamesGatewayStartOnceItIsOnDisk()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();

        // Not started: nothing is synced, so nothing is anchored.
        await harness.Anchors.TickAsync(cancellationToken);
        Assert.Empty(harness.Flush());

        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);

        var record = Assert.Single(harness.Flush());
        var entries = ReadFolderChain(harness.Audit.Folder);
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(entries));
        Assert.Equal(harness.Writer.GatewayStartSeq, record.Seq);
        AssertAnchors(entries[1], record);
        AssertAnchorEmitted(entries[2], entries[1]);
    }

    // ANC-2, ANC-3.
    [Fact]
    public async Task AnchorRecordHasTheEventNameTheAnchorFieldsAndTheResource()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        await harness.StartWriterAsync();

        await harness.Anchors.TickAsync(cancellationToken);

        var record = Assert.Single(harness.Flush());
        Assert.Equal("Gravenward.Audit.Anchor", record.Category);
        Assert.Equal("gravenward.audit.anchor", record.EventId.Name);
        Assert.Equal(LogLevel.Information, record.Level);
        Assert.True(string.IsNullOrEmpty(record.Body), $"the body is '{record.Body}'");
        string[] names = ["gateway_version", "hash", "instance_id", "seq", "ts"];
        Assert.Equal(names, record.Attributes.Keys.Order(StringComparer.Ordinal).ToArray());
        Assert.IsType<long>(record.Attributes["seq"]);
        Assert.Equal(BuildInfo.Version, record.Attributes["gateway_version"]);
        Assert.Equal("gravenward", record.Resource["service.name"]);
        Assert.Equal(BuildInfo.Version, record.Resource["service.version"]);
        Assert.Equal(TelemetryExport.ServiceInstanceId, record.Resource["service.instance.id"]);
    }

    // ANC-1, through the service's own timer.
    [Fact]
    public async Task EachIntervalAnchorsTheNewestEntryOnDisk()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        await harness.StartWriterAsync();
        await harness.Anchors.StartAsync(cancellationToken);
        await harness.WaitForRecordsAsync(1);
        await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 1);

        var decision = await harness.AppendAsync(1);
        await harness.WaitUntilSyncedAsync(decision);
        await harness.WaitForTimerAsync();
        harness.AnchorTime.Advance(AnchorHarness.Interval);

        var records = await harness.WaitForRecordsAsync(2);
        Assert.Equal(decision, records[1].Seq);
        var entries = await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 2);
        var anchored = Assert.Single(entries, entry => Number(entry, "seq") == decision);
        AssertAnchors(anchored, records[1]);
        AssertAnchorEmitted(entries.Last(IsAnchorEmitted), anchored);
    }

    // ANC-5: an anchor_emitted entry does not count as a new entry.
    [Fact]
    public async Task IntervalWithNothingNewEmitsTheLastAnchorAgainWithoutAnEntry()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        var anchorEmitted = Number(ReadFolderChain(harness.Audit.Folder)[^1], "seq");
        await harness.WaitUntilSyncedAsync(anchorEmitted);

        harness.AnchorTime.Advance(AnchorHarness.Interval - TimeSpan.FromSeconds(1));
        await harness.Anchors.TickAsync(cancellationToken);
        Assert.Single(harness.Flush());

        harness.AnchorTime.Advance(TimeSpan.FromSeconds(1));
        await harness.Anchors.TickAsync(cancellationToken);
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(3, records.Count);
        Assert.All(records, record => Assert.Equal(records[0].Attributes, record.Attributes));
        Assert.Equal(harness.Writer.GatewayStartSeq, records[0].Seq);
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(ReadFolderChain(harness.Audit.Folder)));
    }

    // ANC-1, Should: an anchor once 10,000 entries have been synced since the last, without waiting for the interval.
    [Fact]
    public async Task TenThousandEntriesOnDiskAreAnchoredBeforeTheInterval()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        var first = Assert.Single(harness.Flush());

        // 9,000 entries after the anchor_emitted entry: 9,001 since the anchor, not enough.
        var almost = await harness.AppendAsync(9_000);
        await harness.WaitUntilSyncedAsync(almost);
        await harness.Anchors.TickAsync(cancellationToken);
        Assert.Single(harness.Flush());

        var last = await harness.AppendAsync(1_000);
        await harness.WaitUntilSyncedAsync(last);
        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(2, records.Count);
        Assert.True(records[1].Seq >= first.Seq + AnchorService.EntriesPerAnchor, $"anchored seq {records[1].Seq}");
        var entries = ReadFolderChain(harness.Audit.Folder);
        AssertAnchors(Assert.Single(entries, entry => Number(entry, "seq") == records[1].Seq), records[1]);
        Assert.Equal(2, entries.Count(IsAnchorEmitted));
    }

    // ANC-6: an entry written but not yet forced to disk is never anchored.
    [Fact]
    public async Task EntryNotYetOnDiskIsNeverAnchored()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writerTime = new TimerTime();
        await using var harness = AnchorHarness.Create(writerTime);
        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);

        // The writer's clock holds still, so its sync a second after the write never comes.
        var decision = await harness.AppendAsync(1);
        Assert.Equal(harness.Writer.GatewayStartSeq, harness.Writer.LastSynced!.Seq);
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(2, records.Count);
        Assert.All(records, record => Assert.Equal(harness.Writer.GatewayStartSeq, record.Seq));

        await harness.WaitUntilSyncedAsync(decision, () => writerTime.Advance(TimeSpan.FromSeconds(1)));
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        Assert.Equal(decision, harness.Flush()[^1].Seq);
    }

    // OPS-3: the final anchor names gateway_stop, and no anchor_emitted entry follows gateway_stop.
    [Fact]
    public async Task FinalAnchorNamesGatewayStopAndNothingFollowsIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        using var inFlight = new InFlightRequests();
        var startup = new AuditStartup(harness.Writer, inFlight, harness.Log, harness.Anchors);
        await startup.StartAsync(cancellationToken);
        await harness.WaitUntilReadyAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        await harness.AppendAsync(3);

        await startup.StoppingAsync(cancellationToken);
        await startup.StopAsync(cancellationToken);

        var entries = ReadFolderChain(harness.Audit.Folder);
        Assert.Equal(
            "chain_start,gateway_start,anchor_emitted,decision,decision,decision,gateway_stop", Types(entries));
        var records = harness.Exporter.Records;
        Assert.Equal(2, records.Count);
        AssertAnchors(entries[^1], records[^1]);

        // Later ticks do nothing.
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);
        Assert.Equal(2, harness.Exporter.Records.Count);
    }

    // ANC-5: the export never holds up an entry, and a failed export is counted for the metric (TEL-2).
    [Fact]
    public async Task FailedExportIsCountedAndTheEntryStillWritten()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        harness.Exporter.Fail = true;
        await harness.StartWriterAsync();

        await harness.Anchors.TickAsync(cancellationToken);

        Assert.Single(harness.Flush());
        await Eventually.TrueAsync(
            () => harness.Metrics.ExportFailures == 1, () => $"{harness.Metrics.ExportFailures} export failures");
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(ReadFolderChain(harness.Audit.Folder)));
    }

    // ANC-4, ANC-5, section 7.9: a dropped anchor was not emitted, so no anchor_emitted names it; the next interval
    // anchors the newest entry once the queue has room.
    [Fact]
    public async Task AnchorDroppedFromAFullQueueIsCountedAndNotRecordedAsAnchorEmitted()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(queueSize: 1);
        harness.Exporter.Hold();
        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(ReadFolderChain(harness.Audit.Folder)));

        // The startup anchor's export never ends, so the queue of one is full; entries are still written.
        var decision = await harness.AppendAsync(1);
        await harness.WaitUntilSyncedAsync(decision);
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        Assert.Equal(1L, harness.Metrics.DroppedAnchors);
        Assert.Equal(1L, harness.Metrics.ExportFailures);
        Assert.Equal("chain_start,gateway_start,anchor_emitted,decision", Types(ReadFolderChain(harness.Audit.Folder)));
        Assert.Contains(_dropLine, harness.Log.ToString(), StringComparison.Ordinal);

        harness.Exporter.Release();
        Assert.Single(harness.Flush());
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(2, records.Count);
        Assert.Equal(decision, records[1].Seq);
        var entries = ReadFolderChain(harness.Audit.Folder);
        Assert.Equal("chain_start,gateway_start,anchor_emitted,decision,anchor_emitted", Types(entries));
        AssertAnchorEmitted(entries[^1], entries[^2]);
        Assert.Equal(1L, harness.Metrics.ExportFailures);
    }

    // ANC-5: a startup anchor dropped from a full queue is tried again at the next interval, not on each tick.
    [Fact]
    public async Task DroppedStartupAnchorIsTriedAgainOnlyAtTheNextInterval()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(queueSize: 1);
        harness.Exporter.Hold();

        // Another record fills the queue of one; its export waits until the exporter is released.
        var other = new AuditSyncPoint(
            "0123456789abcdef0123456789abcdef", 1, new string('a', 64), "2026-12-01T10:00:00.000Z");
        Assert.True(harness.Export.Emit(other));
        await harness.StartWriterAsync();

        await harness.Anchors.TickAsync(cancellationToken);
        for (var tick = 0; tick < 3; tick++)
        {
            harness.AnchorTime.Advance(AnchorService.PollInterval);
            await harness.Anchors.TickAsync(cancellationToken);
        }

        Assert.Equal(1L, harness.Metrics.DroppedAnchors);
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(harness.Audit.Folder)));

        harness.Exporter.Release();
        Assert.Single(harness.Flush());
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(2, records.Count);
        Assert.Equal(harness.Writer.GatewayStartSeq, records[1].Seq);
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(ReadFolderChain(harness.Audit.Folder)));
        Assert.Equal(1L, harness.Metrics.DroppedAnchors);
    }

    // A tick waits at most a poll interval for an anchor_emitted write; while it hangs the interval still sends the
    // last anchor again, no second entry is started, and the entry is written once the write ends.
    [Fact]
    public async Task HungEntryWriteHoldsUpNeitherTheTickNorTheIntervalAnchor()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(controlledLog: true);
        await harness.StartWriterAsync();
        var logFile = harness.LogFile!;
        logFile.Hold();
        try
        {
            var tick = harness.Anchors.TickAsync(cancellationToken);
            await logFile.WriteWaiting.WaitAsync(AnchorHarness.Timeout, cancellationToken);
            Assert.False(tick.IsCompleted, "the tick waited for the held write");
            harness.AnchorTime.Advance(AnchorService.PollInterval);
            await tick.WaitAsync(AnchorHarness.Timeout, cancellationToken);

            harness.AnchorTime.Advance(AnchorHarness.Interval);
            tick = harness.Anchors.TickAsync(cancellationToken);
            harness.AnchorTime.Advance(AnchorService.PollInterval);
            await tick.WaitAsync(AnchorHarness.Timeout, cancellationToken);

            var records = harness.Flush();
            Assert.Equal(2, records.Count);
            Assert.All(records, record => Assert.Equal(harness.Writer.GatewayStartSeq, record.Seq));
            Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(harness.Audit.Folder)));
        }
        finally
        {
            logFile.Release();
        }

        var entries = await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 1);
        AssertAnchorEmitted(entries[^1], entries[1]);
    }

    // ANC-4: an anchor_emitted the writer could not write is written on a later tick once the writer is ready again.
    [Fact]
    public async Task AnchorEmittedThatWasNotWrittenIsWrittenOnALaterTick()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(controlledLog: true);
        await harness.StartWriterAsync();
        var gatewayStart = harness.Writer.GatewayStartSeq;
        harness.LogFile!.Fault = new IOException("No space left on device");

        await harness.Anchors.TickAsync(cancellationToken);

        Assert.Single(harness.Flush());
        Assert.Contains(
            $"anchor_emitted for seq {gatewayStart} was not written (Failed)",
            harness.Log.ToString(),
            StringComparison.Ordinal);
        Assert.DoesNotContain(ReadFolderChain(harness.Audit.Folder, out _), IsAnchorEmitted);

        // The writer opens the log file again after its retry interval, through a new stream without the fault.
        await Eventually.TrueAsync(
            () => harness.Writer.State.IsReady,
            () => $"the writer is {harness.Writer.State.Status}: {harness.Writer.State.Reason}");
        await harness.Anchors.TickAsync(cancellationToken);

        var entries = ReadFolderChain(harness.Audit.Folder);
        AssertAnchorEmitted(
            Assert.Single(entries, IsAnchorEmitted),
            Assert.Single(entries, entry => Number(entry, "seq") == gatewayStart));
        Assert.Single(harness.Flush());
    }

    // Section 7.5 (Draft 32): log files that are gone when the writer recovers from a fault give a new chain, as at a
    // start. Its seq start again at 0, so it is anchored as at a start, from its gateway_start, at once, and never
    // left behind the seq of the chain that is gone, also when it keeps that chain's instance_id (an unfinished first
    // start): the writer's generation tells the chains apart. The last anchor of the chain that is gone is not sent
    // again, and no anchor_emitted names it in the new chain.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NewChainAfterTheLogFilesAreGoneIsAnchoredAsAtAStart(bool keepInstanceId)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(controlledLog: true);
        await harness.StartWriterAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        var first = Assert.Single(harness.Flush());
        await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 1);

        File.Delete(Path.Combine(harness.Audit.Folder, "audit-000001.jsonl"));
        if (!keepInstanceId)
        {
            File.Delete(Path.Combine(harness.Audit.Folder, "instance_id"));
        }

        harness.LogFile!.Fault = new IOException("No space left on device");
        var lost = await harness.Writer.AppendAsync(
            new JsonObject { [AuditFields.Type] = "decision" }, cancellationToken);
        Assert.Equal(AuditAppendStatus.Failed, lost.Status);
        await Eventually.TrueAsync(
            () => harness.Writer.State.IsReady,
            () => $"the writer is {harness.Writer.State.Status}: {harness.Writer.State.Reason}");

        await harness.Anchors.TickAsync(cancellationToken);

        var records = harness.Flush();
        Assert.Equal(2, records.Count);
        var entries = await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 1);
        Assert.Equal("chain_start,gateway_start,anchor_emitted", Types(entries));
        Assert.Equal(1L, harness.Writer.GatewayStartSeq);
        Assert.Equal(harness.Writer.GatewayStartSeq, records[1].Seq);
        Assert.Equal(keepInstanceId, Equals(first.Attributes["instance_id"], records[1].Attributes["instance_id"]));
        Assert.NotEqual(first.Hash, records[1].Hash);
        AssertAnchors(entries[1], records[1]);
        AssertAnchorEmitted(entries[2], entries[1]);
    }

    // An anchor emitted is recorded even when the stop's token is cancelled while its entry is being written.
    [Fact]
    public async Task AnchorEmittedUnderWayWhenTheStopBeginsIsStillWritten()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create(controlledLog: true);
        await harness.StartWriterAsync();
        var logFile = harness.LogFile!;
        logFile.Hold();
        try
        {
            using var stopping = new CancellationTokenSource();
            var tick = harness.Anchors.TickAsync(stopping.Token);
            await logFile.WriteWaiting.WaitAsync(AnchorHarness.Timeout, cancellationToken);
            await stopping.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => tick);
        }
        finally
        {
            logFile.Release();
        }

        var entries = await WaitForEntriesAsync(harness, entries => entries.Count(IsAnchorEmitted) == 1);
        AssertAnchorEmitted(entries[^1], entries[1]);
    }

    // ANC-3, TEL-4: without OTEL_EXPORTER_OTLP_ENDPOINT, one warning and no anchor work.
    [Fact]
    public async Task WithoutAnEndpointAnchoringIsOffAndSaysSo()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        using var log = new TestLog();
        using var anchors = new AnchorService(
            harness.Writer, export: null, AnchorHarness.Interval, harness.AnchorTime, log);
        await harness.StartWriterAsync();

        await anchors.StartAsync(cancellationToken);
        await anchors.TickAsync(cancellationToken);
        await anchors.StopAsync(cancellationToken);
        await anchors.FinishAsync();

        var warning = Assert.Single(log.Records);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Equal("anchoring_off", warning.EventName);
        Assert.Equal("anchoring is off: OTEL_EXPORTER_OTLP_ENDPOINT is not set (ANC-3)", warning.Message);
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(harness.Audit.Folder)));
    }

    // Section 8: OTEL_SDK_DISABLED=true with an endpoint is the same as no endpoint: no anchor, no anchor_emitted, and
    // the warning names the cause, never the endpoint.
    [Fact]
    public async Task SdkDisabledTurnsAnchoringOffWithAnEndpointSet()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var audit = new TempAuditFolder();
        const string endpoint = "http://collector.example.test:4317";
        var settings = GatewaySettings.Read(name => name switch
        {
            GatewaySettings.AuditDirectoryVariable => audit.Folder,
            GatewaySettings.OtlpEndpointVariable => endpoint,
            GatewaySettings.SdkDisabledVariable => "TRUE",
            _ => null,
        });
        using var log = new TestLog();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(new SingleLoggerFactory(log));
        services.AddGravenwardAudit(_policy, settings);
        await using var provider = services.BuildServiceProvider();
        var writer = provider.GetRequiredService<AuditWriter>();
        var anchors = provider.GetRequiredService<AnchorService>();

        writer.Start();
        await writer.Started.WaitAsync(AnchorHarness.Timeout, cancellationToken);
        await anchors.StartAsync(cancellationToken);
        await anchors.TickAsync(cancellationToken);
        await anchors.StopAsync(cancellationToken);
        await anchors.FinishAsync();
        await writer.DisposeAsync();

        Assert.Null(settings.ExportEndpoint);
        var warning = Assert.Single(log.Records, record => record.EventName == "anchoring_off");
        Assert.Equal("anchoring is off: OTEL_SDK_DISABLED is true (ANC-3)", warning.Message);
        Assert.DoesNotContain(
            log.Records, record => record.Message.Contains("collector.example", StringComparison.Ordinal));
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(audit.Folder)));
    }

    // The anchor service starts after the audit start, which starts the writer, and so stops before the audit stop.
    // The audit telemetry comes first, so that it stops after the audit stop.
    [Fact]
    public async Task AnchorServiceIsTheHostedServiceAfterTheAuditStart()
    {
        using var audit = new TempAuditFolder();
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, 18080),
            new IPEndPoint(IPAddress.Loopback, 18081),
            [],
            audit.Folder,
            otlpEndpoint: new Uri("http://127.0.0.1:9"));
        var services = new ServiceCollection();
        services.AddMetrics();
        services.AddGravenwardAudit(_policy, settings);
        await using var provider = services.BuildServiceProvider();

        var hosted = provider.GetServices<IHostedService>().ToList();

        Assert.Equal(3, hosted.Count);
        Assert.IsType<AuditTelemetry>(hosted[0]);
        Assert.IsType<AuditStartup>(hosted[1]);
        Assert.Same(provider.GetRequiredService<AnchorService>(), hosted[2]);
        Assert.Equal(TimeSpan.FromSeconds(300), provider.GetRequiredService<AnchorService>().Interval);
    }

    [Theory]
    [InlineData("http://collector:4318", "http://collector:4318/v1/logs")]
    [InlineData("http://collector:4318/", "http://collector:4318/v1/logs")]
    [InlineData("https://otel.example.test/base", "https://otel.example.test/base/v1/logs")]
    [InlineData("https://otel.example.test/base/v1/logs", "https://otel.example.test/base/v1/logs")]
    [InlineData("https://otel.example.test/base/v1/logs/", "https://otel.example.test/base/v1/logs")]
    [InlineData("http://collector:4318/v1/logs?key=k", "http://collector:4318/v1/logs?key=k")]
    public void HttpProtobufSendsToTheLogsPathUnderTheEndpoint(string endpoint, string expected)
    {
        Assert.Equal(
            new Uri(expected), OtlpEndpoints.For(new Uri(endpoint), OtlpExportProtocol.HttpProtobuf, OtlpSignal.Logs));
    }

    [Fact]
    public void GrpcSendsToTheEndpointAsItIs()
    {
        var endpoint = new Uri("http://collector:4317");

        Assert.Same(endpoint, OtlpEndpoints.For(endpoint, OtlpExportProtocol.Grpc, OtlpSignal.Logs));
    }

    private static bool IsAnchorEmitted(JsonObject entry) => Text(entry, "type") == _anchorEmitted;

    // ANC-2: the record names the entry.
    private static void AssertAnchors(JsonObject entry, CapturedRecord record)
    {
        Assert.Equal(Text(entry, "instance_id"), record.Attributes["instance_id"]);
        Assert.Equal(Number(entry, "seq"), record.Seq);
        Assert.Equal(Text(entry, "hash"), record.Hash);
        Assert.Equal(Text(entry, "ts"), record.Attributes["ts"]);
    }

    // ANC-4.
    private static void AssertAnchorEmitted(JsonObject emitted, JsonObject anchored)
    {
        Assert.Equal(_anchorEmittedMembers, Joined(emitted.Select(member => member.Key).Order(StringComparer.Ordinal)));
        Assert.Equal(_anchorEmitted, Text(emitted, "type"));
        Assert.Equal(Number(anchored, "seq"), Number(emitted, "anchor_seq"));
        Assert.Equal(Text(anchored, "hash"), Text(emitted, "anchor_hash"));
        Assert.Equal(Text(anchored, "ts"), Text(emitted, "anchor_ts"));
    }

    // anchor_emitted is written after the record is handed over, so a test that sees the record waits for the entry.
    private static async Task<IReadOnlyList<JsonObject>> WaitForEntriesAsync(
        AnchorHarness harness, Func<IReadOnlyList<JsonObject>, bool> done)
    {
        var deadline = DateTime.UtcNow + AnchorHarness.Timeout;
        while (true)
        {
            var entries = ReadFolderChain(harness.Audit.Folder);
            if (done(entries))
            {
                return entries;
            }

            Assert.True(DateTime.UtcNow < deadline, $"the log did not reach the expected entries: {Types(entries)}");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }
}
