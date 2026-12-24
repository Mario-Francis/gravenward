using System.Diagnostics.Metrics;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.Logging;
using ControlledStream = Gravenward.Audit.Tests.Support.ControlledStream;
using TestLog = Gravenward.Audit.Tests.Support.TestLog;

namespace Gravenward.Gateway.Tests.Telemetry;

// T16, TEL-2 from the audit writer: write and sync durations and failures by operation, the queue length, the denies
// dropped (section 7.7) and the free disk space of the audit folder, read on a timer of its own and left without a
// value, with one warning, while it cannot be read. Every duration histogram has the agreed bucket boundaries.
public sealed class AuditTelemetryTests : IAsyncDisposable
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    private readonly Meter _meter = new(GatewayTelemetry.Name);
    private readonly InstrumentRecorder _instruments;
    private readonly GatewayMetrics _metrics;
    private readonly TempAuditFolder _audit = new();
    private readonly TestLog _log = new();
    private AuditWriter? _writer;

    public AuditTelemetryTests()
    {
        _instruments = new InstrumentRecorder(_meter);
        _metrics = new GatewayMetrics(_meter);
    }

    public async ValueTask DisposeAsync()
    {
        if (_writer is not null)
        {
            await _writer.DisposeAsync();
        }

        _instruments.Dispose();
        _meter.Dispose();
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task WritesAndSyncsAreTimedByOperation()
    {
        await StartWriterAsync();

        var timed = _instruments.Of(GatewayMetrics.AuditWriteDurationName);
        Assert.Contains(timed, measurement => measurement.TagText == "gravenward.audit.operation=write");
        Assert.Contains(timed, measurement => measurement.TagText == "gravenward.audit.operation=sync");
        Assert.Empty(_instruments.Of(GatewayMetrics.AuditWriteFailuresName));
    }

    [Fact]
    public async Task FailedWriteIsCountedByOperation()
    {
        ControlledStream? log = null;
        var writer = await StartWriterAsync(path => log = new ControlledStream(path));
        log!.Fault = new IOException("No space left on device");

        var lost = await writer.AppendAsync(
            new JsonObject { ["type"] = "lost" }, TestContext.Current.CancellationToken);

        Assert.Equal(AuditAppendStatus.Failed, lost.Status);
        var failure = Assert.Single(_instruments.Of(GatewayMetrics.AuditWriteFailuresName));
        Assert.Equal("gravenward.audit.operation=write", failure.TagText);
        Assert.Equal(1d, failure.Value);
    }

    [Theory]
    [InlineData(AuditOperation.Write, "write")]
    [InlineData(AuditOperation.Sync, "sync")]
    [InlineData(AuditOperation.Rotate, "rotate")]
    [InlineData(AuditOperation.WriteCheck, "write_check")]
    [InlineData(AuditOperation.Recover, "recover")]
    public void OperationsHaveTheirAgreedNames(AuditOperation operation, string name)
    {
        _metrics.RecordFailure(operation);

        Assert.Equal(name, GatewayMetrics.OperationName(operation));
        Assert.Equal(
            "gravenward.audit.operation=" + name,
            Assert.Single(_instruments.Of(GatewayMetrics.AuditWriteFailuresName)).TagText);
    }

    [Fact]
    public async Task QueueLengthAndDroppedDeniesAreObserved()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var writer = await StartWriterAsync(path => log = new ControlledStream(path));
        using var telemetry = Observer(writer, _ => 1);

        log!.Hold();
        var first = writer.AppendAsync(new JsonObject { ["type"] = "first" }, cancellationToken).AsTask();
        await log.WriteWaiting.WaitAsync(_timeout, cancellationToken);
        var second = writer.AppendAsync(new JsonObject { ["type"] = "second" }, cancellationToken).AsTask();
        _instruments.Observe();
        log.Release();
        await Task.WhenAll(first, second);

        Assert.Equal(1d, Assert.Single(_instruments.Of(AuditTelemetry.QueueLengthName)).Value);
        Assert.Equal(0d, Assert.Single(_instruments.Of(AuditTelemetry.DeniesDroppedName)).Value);
    }

    [Fact]
    public async Task FreeDiskSpaceIsTheLastValueRead()
    {
        var writer = await StartWriterAsync();
        using var telemetry = Observer(writer, folder =>
        {
            Assert.Equal(writer.Folder, folder);
            return 12_345;
        });

        _instruments.Observe();
        Assert.Empty(_instruments.Of(AuditTelemetry.DiskAvailableName));
        await telemetry.RefreshDiskAvailableAsync(TestContext.Current.CancellationToken);
        _instruments.Observe();

        Assert.Equal(12_345d, Assert.Single(_instruments.Of(AuditTelemetry.DiskAvailableName)).Value);
        Assert.Empty(_log.Records);
    }

    // No value and one warning while it cannot be read; a value again once it can.
    [Fact]
    public async Task FreeDiskSpaceThatCannotBeReadHasNoValueAndOneWarning()
    {
        var writer = await StartWriterAsync();
        var fail = true;
        using var telemetry = Observer(writer, _ => fail ? throw new IOException("Input/output error") : 7);

        await telemetry.RefreshDiskAvailableAsync(TestContext.Current.CancellationToken);
        await telemetry.RefreshDiskAvailableAsync(TestContext.Current.CancellationToken);
        _instruments.Observe();
        Assert.Empty(_instruments.Of(AuditTelemetry.DiskAvailableName));
        var warning = Assert.Single(_log.Records);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Equal("audit_disk_space_unreadable", warning.EventName);
        Assert.Contains("(IOException)", warning.Message, StringComparison.Ordinal);

        fail = false;
        await telemetry.RefreshDiskAvailableAsync(TestContext.Current.CancellationToken);
        _instruments.Observe();
        Assert.Equal(7d, Assert.Single(_instruments.Of(AuditTelemetry.DiskAvailableName)).Value);
    }

    // A read that hangs, as statvfs can on a file system that stops answering, is given up: no value, one warning,
    // and no second read started while the first has not ended.
    [Fact]
    public async Task FreeDiskSpaceReadThatHangsIsGivenUp()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await StartWriterAsync();
        using var release = new ManualResetEventSlim();
        var reads = 0;
        using var telemetry = new AuditTelemetry(_metrics, writer, TimeProvider.System, _log, _ =>
        {
            Interlocked.Increment(ref reads);
            release.Wait(_timeout, cancellationToken);
            return 9;
        })
        {
            DiskReadTimeout = TimeSpan.FromMilliseconds(100),
        };

        await telemetry.RefreshDiskAvailableAsync(cancellationToken);
        await telemetry.RefreshDiskAvailableAsync(cancellationToken);

        Assert.Null(telemetry.DiskAvailable);
        var warning = Assert.Single(_log.Records);
        Assert.Contains("(TimeoutException)", warning.Message, StringComparison.Ordinal);
        Assert.Equal(1, Volatile.Read(ref reads));

        release.Set();
        await telemetry.RefreshDiskAvailableAsync(cancellationToken);
        Assert.Equal((long?)9, telemetry.DiskAvailable);
    }

    // DEP-2: the host's stop never waits for a read that hangs.
    [Fact]
    public async Task StopDoesNotWaitForAReadThatHangs()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await StartWriterAsync();
        using var release = new ManualResetEventSlim();
        using var reading = new ManualResetEventSlim();
        using var telemetry = Observer(writer, _ =>
        {
            reading.Set();
            release.Wait(_timeout, cancellationToken);
            return 9;
        });

        await telemetry.StartAsync(cancellationToken);
        Assert.True(reading.Wait(_timeout, cancellationToken), "the first read did not start");
        var stop = System.Diagnostics.Stopwatch.StartNew();
        await telemetry.StopAsync(cancellationToken).WaitAsync(_timeout, cancellationToken);
        var stopped = stop.Elapsed;
        release.Set();

        Assert.True(stopped < TimeSpan.FromSeconds(2), $"the stop took {stopped.TotalMilliseconds} ms");
    }

    // DriveInfo on a folder that is not a mount point: the file system it is on.
    [Fact]
    public async Task FreeDiskSpaceOfARealFolderIsRead()
    {
        var writer = await StartWriterAsync();
        using var telemetry = new AuditTelemetry(_metrics, writer, TimeProvider.System, new LoggerFor(_log));

        await telemetry.RefreshDiskAvailableAsync(TestContext.Current.CancellationToken);

        Assert.True(telemetry.DiskAvailable > 0, $"{telemetry.DiskAvailable} bytes free");
        Assert.Empty(_log.Records);
    }

    [Theory]
    [InlineData(GatewayMetrics.RequestDurationName)]
    [InlineData(GatewayMetrics.UpstreamDurationName)]
    [InlineData(GatewayMetrics.AuditWriteDurationName)]
    public void DurationsAreInSecondsWithTheAgreedBuckets(string name)
    {
        _metrics.RecordRequest("api", "allow", "allowed", TimeSpan.FromMilliseconds(3));
        _metrics.RecordUpstream("api", GatewayMetrics.UpstreamResponse, TimeSpan.FromMilliseconds(2));
        _metrics.RecordDuration(AuditOperation.Write, TimeSpan.FromMilliseconds(1));

        var instrument = Assert.IsType<Histogram<double>>(Assert.Single(_instruments.Of(name)).Instrument);
        Assert.Equal("s", instrument.Unit);
        Assert.Equal(
            "0.0005,0.001,0.0025,0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10,30,60,120",
            string.Join(',', instrument.Advice?.HistogramBucketBoundaries ?? Array.Empty<double>()));
    }

    private AuditTelemetry Observer(AuditWriter writer, Func<string, long> readAvailable) =>
        new(_metrics, writer, TimeProvider.System, _log, readAvailable);

    private async Task<AuditWriter> StartWriterAsync(Func<string, Stream>? openLog = null)
    {
        var writer = new AuditWriter(new AuditWriterOptions
        {
            Folder = _audit.Folder,
            GatewayStart = new AuditGatewayStart(
                "1.2.3-test",
                "0123456789ab",
                "2026-12-01T10:00:00Z",
                AnchorHarness.PolicyHash,
                allowHttpIssuers: false),
            Metrics = _metrics,
            OpenLog = openLog,
            RetryInterval = TimeSpan.FromMinutes(1),
        });
        _writer = writer;
        writer.Start();
        var state = await writer.Started.WaitAsync(_timeout, TestContext.Current.CancellationToken);
        Assert.True(state.IsReady, $"the writer is {state.Status}: {state.Reason}");
        return writer;
    }

    private sealed class LoggerFor(TestLog log) : ILogger<AuditTelemetry>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => log.BeginScope(state);

        public bool IsEnabled(LogLevel logLevel) => log.IsEnabled(logLevel);

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            log.Log(logLevel, eventId, state, exception, formatter);
    }
}
