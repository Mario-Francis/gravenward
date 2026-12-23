using System.Diagnostics;
using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Tests.Support;

namespace Gravenward.Gateway.Tests.Anchoring;

// T15, ANC-5 and TEL-2 (section 7.9): the export queue is bounded. With an export that never ends, an anchor that finds
// the queue full is dropped at once and counted, in the export failures metric too, and the anchors still queued when
// the stop's export ends are counted as dropped, once.
public sealed class AnchorQueueTests
{
    private const int _queueSize = 4;

    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    [Fact]
    public void FullExportQueueDropsTheAnchorAndCountsItAsAnExportFailure()
    {
        using var meter = new Meter(AnchorMetrics.MeterName);
        using var counted = new ExportFailureCounter(meter);
        var metrics = new AnchorMetrics(meter);
        var exporter = new CapturingLogExporter();
        using var export = new AnchorExport(exporter, metrics, _queueSize);
        using var held = new HeldExport(exporter);

        for (var seq = 1; seq <= _queueSize; seq++)
        {
            Assert.True(export.Emit(Anchor(seq)), $"anchor {seq} was dropped");
        }

        Assert.False(export.Emit(Anchor(_queueSize + 1)));

        Assert.Equal(1L, metrics.DroppedAnchors);
        Assert.Equal(1L, metrics.ExportFailures);
        Assert.Equal(1L, counted.Total);
        Assert.Equal<long>(_queueSize, export.Pending);

        // Once the export ends, the queue has room again, and only the dropped anchor is missing. The flush can end
        // once the batch is read, before the export gives its places back, so the test waits for that.
        held.Dispose();
        Assert.True(export.ForceFlush(_timeout), "the anchors were not exported");
        Eventually.True(() => export.Pending == 0, () => $"{export.Pending} anchors are still pending");
        Assert.True(export.Emit(Anchor(_queueSize + 2)));
        Assert.True(export.ForceFlush(_timeout), "the anchors were not exported");
        Eventually.True(() => export.Pending == 0, () => $"{export.Pending} anchors are still pending");
        long[] exported = [1, 2, 3, 4, 6];
        Assert.Equal(exported, exporter.Records.Select(record => record.Seq).ToArray());
        Assert.Equal(1L, metrics.ExportFailures);
    }

    [Fact]
    public void EmitDoesNotWaitWhileTheExportQueueIsFull()
    {
        using var meter = new Meter(AnchorMetrics.MeterName);
        var metrics = new AnchorMetrics(meter);
        var exporter = new CapturingLogExporter();
        using var export = new AnchorExport(exporter, metrics, _queueSize);
        using var held = new HeldExport(exporter);
        for (var seq = 1; seq <= _queueSize; seq++)
        {
            Assert.True(export.Emit(Anchor(seq)), $"anchor {seq} was dropped");
        }

        var emitting = Stopwatch.StartNew();
        for (var seq = _queueSize + 1; seq <= _queueSize + 1_000; seq++)
        {
            Assert.False(export.Emit(Anchor(seq)));
        }

        emitting.Stop();
        Assert.True(
            emitting.Elapsed < TimeSpan.FromSeconds(1), $"1,000 emits took {emitting.Elapsed.TotalMilliseconds} ms");
        Assert.Equal(1_000L, metrics.DroppedAnchors);
        Assert.Equal<long>(_queueSize, export.Pending);
    }

    [Fact]
    public async Task AnchorsStillQueuedWhenTheStopTimesOutAreCountedAsDropped()
    {
        using var meter = new Meter(AnchorMetrics.MeterName);
        using var counted = new ExportFailureCounter(meter);
        var metrics = new AnchorMetrics(meter);
        var exporter = new CapturingLogExporter { Fail = true };
        using var export = new AnchorExport(exporter, metrics, _queueSize);
        using var held = new HeldExport(exporter);
        for (var seq = 1; seq <= 3; seq++)
        {
            Assert.True(export.Emit(Anchor(seq)), $"anchor {seq} was dropped");
        }

        Assert.False(export.Shutdown(TimeSpan.FromMilliseconds(200)));

        Assert.Equal(3L, metrics.DroppedAnchors);
        Assert.Equal(3L, metrics.ExportFailures);
        Assert.Equal(3L, counted.Total);

        // After the stop, an anchor has nowhere to go.
        Assert.False(export.Emit(Anchor(4)));
        Assert.Equal(4L, metrics.DroppedAnchors);

        // The export that the stop gave up on fails later; its anchors were counted already.
        held.Dispose();
        var deadline = DateTime.UtcNow + _timeout;
        while (exporter.ExportsEnded == 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "the held export did not end");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal(4L, metrics.DroppedAnchors);
        Assert.Equal(4L, metrics.ExportFailures);
        Assert.Equal(4L, counted.Total);
        Assert.Equal(0L, export.Pending);
    }

    [Fact]
    public void StopThatExportsEveryAnchorDropsNone()
    {
        using var meter = new Meter(AnchorMetrics.MeterName);
        var metrics = new AnchorMetrics(meter);
        var exporter = new CapturingLogExporter();
        using var export = new AnchorExport(exporter, metrics, _queueSize);
        Assert.True(export.Emit(Anchor(1)));
        Assert.True(export.Emit(Anchor(2)));

        Assert.True(export.Shutdown(_timeout), "the stop's export did not end");

        Assert.Equal(2, exporter.Records.Count);
        Assert.Equal(0L, metrics.ExportFailures);
    }

    private static AuditSyncPoint Anchor(long seq) =>
        new("0123456789abcdef0123456789abcdef", seq, new string('a', 64), "2026-12-01T10:00:00.000Z");

    // Holds the exports until disposed, also when a test fails, so that disposing the export never waits for one.
    private sealed class HeldExport : IDisposable
    {
        private readonly CapturingLogExporter _exporter;

        public HeldExport(CapturingLogExporter exporter)
        {
            _exporter = exporter;
            exporter.Hold();
        }

        public void Dispose() => _exporter.Release();
    }

    // What the gravenward.audit.anchor.export_failures instrument of one meter has counted.
    private sealed class ExportFailureCounter : IDisposable
    {
        private readonly MeterListener _listener = new();
        private long _total;

        public ExportFailureCounter(Meter meter)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (ReferenceEquals(instrument.Meter, meter) && instrument.Name == AnchorMetrics.ExportFailuresName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>((_, value, _, _) => Interlocked.Add(ref _total, value));
            _listener.Start();
        }

        public long Total => Interlocked.Read(ref _total);

        public void Dispose() => _listener.Dispose();
    }
}
