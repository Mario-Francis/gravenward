using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T13, OPS-3: gateway_stop is the writer's last entry. Entries queued before it are written first; every append after
// it is refused, also while a stop waits for a write that hangs (the T12 note on DisposeAsync's timeout).
public sealed class AuditLastEntryTests : IDisposable
{
    private readonly TestAuditFolder _folder = new();
    private ControlledStream? _log;

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task LastEntryFollowsEverythingQueuedAndNothingFollowsIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync();
        var log = _log!;
        log.Hold();
        var a = Append(writer, "a");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var b = Append(writer, "b");

        var last = writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken).AsTask();
        var late = await Append(writer, "late");
        var secondLast = await writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Stopped), late);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Stopped), secondLast);
        log.Release();
        Assert.Equal(2, (await a.WaitAsync(TestWriters.Timeout, cancellationToken)).Seq);
        Assert.Equal(3, (await b.WaitAsync(TestWriters.Timeout, cancellationToken)).Seq);
        Assert.Equal(4, (await last.WaitAsync(TestWriters.Timeout, cancellationToken)).Seq);
        Assert.Equal("chain_start,gateway_start,a,b,gateway_stop", Types(ReadChain(_folder.FirstLogPath)));
    }

    // Only the queue's draining can make room once the last entry is asked for, so it waits rather than fail.
    [Fact]
    public async Task LastEntryWaitsForRoomInAFullQueue()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync(queueCapacity: 1);
        var log = _log!;
        log.Hold();
        var a = Append(writer, "a");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var b = Append(writer, "b");

        var last = writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken).AsTask();

        Assert.False(last.IsCompleted);
        Assert.Equal(AuditAppendStatus.Stopped, (await Append(writer, "late")).Status);
        log.Release();
        Assert.True((await last.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        Assert.True((await a).IsWritten);
        Assert.True((await b).IsWritten);
        Assert.Equal("chain_start,gateway_start,a,b,gateway_stop", Types(ReadChain(_folder.FirstLogPath)));
    }

    [Fact]
    public async Task WriterThatCannotWriteRefusesTheLastEntryAndEveryOneAfterIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync();
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendStatus.Failed, (await Append(writer, "lost")).Status);

        var last = await writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), last);
        Assert.Equal(AuditAppendStatus.Stopped, (await Append(writer, "late")).Status);
    }

    [Fact]
    public async Task NothingFollowsTheLastEntryWhenTheStopStopsWaitingForAHungWrite()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await StartAsync(stopTimeout: TimeSpan.FromMilliseconds(300));
        var log = _log!;
        log.Hold();
        var hung = Append(writer, "hung");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var last = writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken).AsTask();

        await writer.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
        var late = await Append(writer, "late");
        log.Release();

        Assert.Equal(AuditAppendStatus.Stopped, late.Status);
        Assert.True((await hung.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        Assert.True((await last.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        await TestWriters.WaitForAsync(() => log.IsDisposed, () => "the log file is still open");
        Assert.Equal("chain_start,gateway_start,hung,gateway_stop", Types(ReadChain(_folder.FirstLogPath)));
    }

    private Task<AuditWriter> StartAsync(int queueCapacity = AuditWriter.QueueCapacity, TimeSpan? stopTimeout = null) =>
        TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            queueCapacity: queueCapacity,
            openLog: path => _log = new ControlledStream(path),
            retryInterval: TimeSpan.FromMinutes(1),
            stopTimeout: stopTimeout));

    private static Task<AuditAppendResult> Append(AuditWriter writer, string type) =>
        writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken).AsTask();
}
