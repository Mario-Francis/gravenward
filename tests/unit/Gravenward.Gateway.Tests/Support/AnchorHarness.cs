using System.Diagnostics.Metrics;
using System.Globalization;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using ControlledStream = Gravenward.Audit.Tests.Support.ControlledStream;
using TimerTime = Gravenward.Audit.Tests.Support.FakeTime;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// A real audit writer in a folder of its own, and the anchor service over it, exporting to a
/// <see cref="CapturingLogExporter"/>. The service's clock is <see cref="AnchorTime"/>, which moves only when a test
/// moves it; the writer's is the system's unless a test gives one, so that it syncs within a second (AUD-10). With
/// <c>controlledLog</c>, the writer's log file is a <see cref="ControlledStream"/>, <see cref="LogFile"/>, whose writes
/// a test can hold or fail. Nothing is started.
/// </summary>
internal sealed class AnchorHarness : IAsyncDisposable
{
    public const string PolicyHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>The default interval (section 8).</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(GatewaySettings.DefaultAnchorIntervalSeconds);

    private readonly Meter _meter = new(AnchorMetrics.MeterName);

    private AnchorHarness(TimeProvider writerTime, int queueSize, bool controlledLog)
    {
        Writer = new AuditWriter(new AuditWriterOptions
        {
            Folder = Audit.Folder,
            GatewayStart = new AuditGatewayStart(
                "1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", PolicyHash, allowHttpIssuers: false),
            TimeProvider = writerTime,
            Log = Log,
            OpenLog = controlledLog ? (path => LogFile = new ControlledStream(path)) : null,

            // A failed write is tried again soon, for the tests that fail one.
            RetryInterval = TimeSpan.FromMilliseconds(200),
        });
        Metrics = new AnchorMetrics(_meter);
        Export = new AnchorExport(Exporter, Metrics, queueSize);
        Anchors = new AnchorService(Writer, Export, Interval, AnchorTime, Log);
    }

    public TempAuditFolder Audit { get; } = new();

    /// <summary>The operating log of the writer and the anchor service.</summary>
    public StringWriter Log { get; } = new(CultureInfo.InvariantCulture);

    public TimerTime AnchorTime { get; } = new();

    public CapturingLogExporter Exporter { get; } = new();

    public AnchorMetrics Metrics { get; }

    public AuditWriter Writer { get; }

    public AnchorExport Export { get; }

    public AnchorService Anchors { get; }

    /// <summary>The log file the writer has open, when made with <c>controlledLog</c>; null before.</summary>
    public ControlledStream? LogFile { get; private set; }

    /// <param name="queueSize">
    /// The export queue's size, <see cref="AnchorExport.QueueSize"/> unless a test fills it.
    /// </param>
    /// <param name="controlledLog">Makes the writer's log file a <see cref="ControlledStream"/>.</param>
    public static AnchorHarness Create(
        TimeProvider? writerTime = null,
        int queueSize = AnchorExport.QueueSize,
        bool controlledLog = false) =>
        new(writerTime ?? TimeProvider.System, queueSize, controlledLog);

    /// <summary>Starts the writer and waits until it is ready, so gateway_start is on disk.</summary>
    public async Task StartWriterAsync()
    {
        Writer.Start();
        await WaitUntilReadyAsync();
    }

    public async Task WaitUntilReadyAsync()
    {
        var state = await Writer.Started.WaitAsync(Timeout, TestContext.Current.CancellationToken);
        Assert.True(state.Status == AuditWriterStatus.Ready, $"the writer is {state.Status}: {state.Reason}");
    }

    /// <summary>
    /// Exports what is queued, then the records exported so far. The flush can end once the batch is read, before the
    /// export has returned, so it then waits until no record is pending: by then each export has returned. A failed
    /// export may be counted a moment later still.
    /// </summary>
    public IReadOnlyList<CapturedRecord> Flush()
    {
        Assert.True(Export.ForceFlush(Timeout), "the anchor records were not exported");
        Eventually.True(() => Export.Pending == 0, () => $"{Export.Pending} anchor records are still being exported");
        return Exporter.Records;
    }

    /// <summary>Appends <paramref name="count"/> entries, as many requests at once, and returns the last seq.</summary>
    public async Task<long> AppendAsync(int count)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        const int atOnce = 500;
        var last = -1L;
        for (var done = 0; done < count; done += atOnce)
        {
            var batch = Enumerable.Range(0, Math.Min(atOnce, count - done))
                .Select(_ => Writer.AppendAsync(Entry(), cancellationToken).AsTask());
            foreach (var result in await Task.WhenAll(batch))
            {
                Assert.True(result.IsWritten, $"an entry was not written: {result.Status}");
                last = Math.Max(last, result.Seq);
            }
        }

        return last;
    }

    /// <summary>
    /// Waits until the writer has synced up to <paramref name="seq"/>; <paramref name="nudge"/> runs between looks, to
    /// move a writer's clock that a test holds.
    /// </summary>
    public async Task WaitUntilSyncedAsync(long seq, Action? nudge = null)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (Writer.LastSynced is not { } synced || synced.Seq < seq)
        {
            Assert.True(DateTime.UtcNow < deadline, $"the writer did not sync up to seq {seq}");
            nudge?.Invoke();
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>Waits until at least <paramref name="count"/> records have been exported.</summary>
    public async Task<IReadOnlyList<CapturedRecord>> WaitForRecordsAsync(int count)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (true)
        {
            var records = Flush();
            if (records.Count >= count)
            {
                return records;
            }

            Assert.True(DateTime.UtcNow < deadline, $"only {records.Count} anchor records were exported, not {count}");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>Waits until the service's timer is waiting, so that moving <see cref="AnchorTime"/> runs it.</summary>
    public async Task WaitForTimerAsync()
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (AnchorTime.PendingTimerCount == 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "the anchor service's timer was not started");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        Exporter.Release();
        LogFile?.Release();
        await Anchors.StopAsync(CancellationToken.None);
        Anchors.Dispose();
        await Writer.DisposeAsync();
        _meter.Dispose();
        Log.Dispose();
        Audit.Dispose();
    }

    private static JsonObject Entry() => new()
    {
        [AuditFields.Type] = "decision",
        ["decision"] = "allow",
        ["reason"] = "allowed",
    };
}
