using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Writing;

// T16, TEL-2: the writer times each batch written and each sync, counts each write, sync, rotation, write check and
// recovery that fails, and gives the length of its queue.
public sealed class AuditMetricsTests : IDisposable
{
    private readonly TestAuditFolder _folder = new();
    private readonly RecordingMetrics _metrics = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task WritesAndSyncsAreTimed()
    {
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, metrics: _metrics)))
        {
            // The start writes chain_start and gateway_start in one batch and syncs them at once.
            Assert.Equal("Write,Sync", string.Join(',', _metrics.Timed));
            Assert.True((await Append(writer, "one")).IsWritten);
            Assert.Equal(2, _metrics.Timed.Count(operation => operation == AuditOperation.Write));
        }

        // The stop syncs what was written since.
        Assert.Equal(AuditOperation.Sync, _metrics.Timed[^1]);
        Assert.Empty(_metrics.Failed);
    }

    [Fact]
    public async Task FailedWriteIsCounted()
    {
        ControlledStream? log = null;
        var options = TestWriters.Options(
            _folder.Root, metrics: _metrics, openLog: path => log = new ControlledStream(path));
        await using var writer = await TestWriters.StartAsync(options);
        log!.Fault = new IOException("No space left on device");

        Assert.Equal(AuditAppendStatus.Failed, (await Append(writer, "lost")).Status);
        Assert.Equal("Write", string.Join(',', _metrics.Failed));
    }

    [Fact]
    public async Task FailedSyncIsCounted()
    {
        var options = TestWriters.Options(
            _folder.Root,
            metrics: _metrics,
            openLog: path => new ControlledStream(path) { SyncFault = new IOException("Input/output error") });

        await using var writer = await TestWriters.StartAsync(options, AuditWriterStatus.Faulted);

        Assert.Equal("Sync", string.Join(',', _metrics.Failed));
        Assert.DoesNotContain(AuditOperation.Sync, _metrics.Timed);
    }

    [Fact]
    public async Task FailedWriteCheckIsCounted()
    {
        var options = TestWriters.Options(
            _folder.Root,
            metrics: _metrics,
            checkWritable: _ => throw new UnauthorizedAccessException("Read-only file system"));

        await using var writer = await TestWriters.StartAsync(options, AuditWriterStatus.Faulted);

        Assert.Equal("WriteCheck", string.Join(',', _metrics.Failed));
    }

    [Fact]
    public async Task ChainThatCannotBeOpenedIsAFailedRecovery()
    {
        var options = TestWriters.Options(
            _folder.Root,
            metrics: _metrics,
            openLog: _ => throw new IOException("Input/output error"));

        await using var writer = await TestWriters.StartAsync(options, AuditWriterStatus.Faulted);

        Assert.Equal("Recover", string.Join(',', _metrics.Failed));
    }

    [Fact]
    public async Task NextFileThatCannotBeOpenedIsAFailedRotation()
    {
        var options = TestWriters.Options(
            _folder.Root,
            metrics: _metrics,
            rotateBytes: 1000,
            openLog: path => path.EndsWith("audit-000002.jsonl", StringComparison.Ordinal)
                ? throw new IOException("Input/output error")
                : new ControlledStream(path));
        await using var writer = await TestWriters.StartAsync(options);

        var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 500) };
        Assert.Equal(
            AuditAppendStatus.Failed,
            (await writer.AppendAsync(big, TestContext.Current.CancellationToken)).Status);

        // The old file was synced before the rotation failed.
        Assert.Equal("Rotate", string.Join(',', _metrics.Failed));
    }

    [Fact]
    public async Task QueueLengthCountsTheEntriesWaiting()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var options = TestWriters.Options(_folder.Root, openLog: path => log = new ControlledStream(path));
        await using var writer = await TestWriters.StartAsync(options);
        Assert.Equal(0, writer.QueueLength);

        log!.Hold();
        var first = Append(writer, "first");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var waiting = new[] { Append(writer, "second"), Append(writer, "third") };

        // The first is being written; the other two are queued.
        Assert.Equal(2, writer.QueueLength);
        log.Release();
        Assert.True((await first).IsWritten);
        foreach (var entry in waiting)
        {
            Assert.True((await entry).IsWritten);
        }

        Assert.Equal(0, writer.QueueLength);
    }

    private static Task<AuditAppendResult> Append(AuditWriter writer, string type) =>
        writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken).AsTask();

    private sealed class RecordingMetrics : IAuditWriterMetrics
    {
        private readonly List<AuditOperation> _timed = [];
        private readonly List<AuditOperation> _failed = [];

        public IReadOnlyList<AuditOperation> Timed
        {
            get
            {
                lock (_timed)
                {
                    return [.. _timed];
                }
            }
        }

        public IReadOnlyList<AuditOperation> Failed
        {
            get
            {
                lock (_failed)
                {
                    return [.. _failed];
                }
            }
        }

        public void RecordDuration(AuditOperation operation, TimeSpan duration)
        {
            Assert.True(duration >= TimeSpan.Zero);
            lock (_timed)
            {
                _timed.Add(operation);
            }
        }

        public void RecordFailure(AuditOperation operation)
        {
            lock (_failed)
            {
                _failed.Add(operation);
            }
        }
    }
}
