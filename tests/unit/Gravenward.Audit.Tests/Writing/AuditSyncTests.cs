using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-10. Entries are forced to disk together, at most a second after they were written even when no more come,
// at once after a start, and when the writer stops; LastSynced names the newest one (ANC-6). The clock and its timers
// move only when a test moves them, and the log stream counts the syncs.
public sealed class AuditSyncTests : IDisposable
{
    private static readonly TimeSpan _second = TimeSpan.FromSeconds(1);

    private readonly TestAuditFolder _folder = new();
    private readonly FakeTime _time = new();
    private ControlledStream? _log;

    public void Dispose()
    {
        // The writer owns and closes the log stream; a second Dispose does nothing.
        _log?.Dispose();
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task StartEntriesAreForcedToDiskAtOnce()
    {
        await using var writer = await StartAsync();

        Assert.Equal(1, _log!.SyncCount);
        var gatewayStart = ReadChain(_folder.FirstLogPath)[1];
        Assert.Equal(
            new AuditSyncPoint(Text(gatewayStart, "instance_id"), 1, Text(gatewayStart, "hash"), Text(gatewayStart, "ts")),
            writer.LastSynced);
    }

    [Fact]
    public async Task EntryIsForcedToDiskWithinASecondWhenNoMoreCome()
    {
        await using var writer = await StartAsync();

        var result = await AppendAsync(writer, "test");
        Assert.Equal(2, result.Seq);
        await WaitUntilWaitingAsync(_second);

        _time.Advance(_second - TimeSpan.FromMilliseconds(1));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(1, _log!.SyncCount);
        Assert.Equal(1, writer.LastSynced!.Seq);

        _time.Advance(TimeSpan.FromMilliseconds(1));
        await TestWriters.WaitForAsync(() => _log.SyncCount == 2, () => $"{_log.SyncCount} syncs");
        var entry = ReadChain(_folder.FirstLogPath)[^1];
        Assert.Equal(new AuditSyncPoint(Text(entry, "instance_id"), 2, result.Hash!, Text(entry, "ts")), writer.LastSynced);
    }

    // Fsync batching: what is written within the second is synced once.
    [Fact]
    public async Task EntriesWrittenWithinASecondAreForcedToDiskTogether()
    {
        await using var writer = await StartAsync();

        for (var i = 0; i < 5; i++)
        {
            await AppendAsync(writer, "test");
        }

        await WaitUntilWaitingAsync(_second);
        Assert.Equal(1, _log!.SyncCount);

        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => _log.SyncCount == 2, () => $"{_log.SyncCount} syncs");
        Assert.Equal(6, writer.LastSynced!.Seq);
        Assert.Equal(2, _log.SyncCount);
    }

    [Fact]
    public async Task EntryWrittenMoreThanASecondAfterTheLastSyncIsForcedToDiskAtOnce()
    {
        await using var writer = await StartAsync();
        _time.Advance(TimeSpan.FromSeconds(3));

        await AppendAsync(writer, "test");

        await TestWriters.WaitForAsync(() => _log!.SyncCount == 2, () => $"{_log!.SyncCount} syncs");
        Assert.Equal(2, writer.LastSynced!.Seq);
    }

    // OPS-3: nothing written is left off the disk when the writer stops, however recently it was written.
    [Fact]
    public async Task DisposeForcesTheLastEntriesToDisk()
    {
        var writer = await StartAsync();
        await AppendAsync(writer, "test");
        Assert.Equal(1, _log!.SyncCount);

        await writer.DisposeAsync().AsTask().WaitAsync(TestWriters.Timeout, TestContext.Current.CancellationToken);

        Assert.Equal(2, _log.SyncCount);
        Assert.Equal(2, writer.LastSynced!.Seq);
        Assert.True(_log.IsDisposed);
    }

    // OPS-2: the folder is checked every five seconds, by the same timers.
    [Fact]
    public async Task FolderIsCheckedEveryFiveSeconds()
    {
        var checks = 0;
        await using var writer = await StartAsync(checkWritable: _ => Interlocked.Increment(ref checks));
        Assert.Equal(1, Volatile.Read(ref checks));

        await WaitUntilWaitingAsync(TimeSpan.FromSeconds(5));
        _time.Advance(TimeSpan.FromSeconds(4));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(1, Volatile.Read(ref checks));

        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => Volatile.Read(ref checks) == 2, () => $"{Volatile.Read(ref checks)} checks");
        Assert.True(writer.State.IsReady);
    }

    // A sync that fails is a write error: faulted, then ready again once a retry has reopened the log file and synced it.
    // The entry was written before the sync, so its caller heard it was written (AUD-10).
    [Fact]
    public async Task SyncThatFailsFaultsTheWriterUntilARetryRecoversIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var options = TestWriters.Options(
            _folder.Root,
            openLog: path => log = new ControlledStream(path),
            retryInterval: TimeSpan.FromMilliseconds(500));
        await using var writer = await TestWriters.StartAsync(options);
        log!.SyncFault = new IOException("Input/output error");

        var written = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);
        Assert.True(written.IsWritten);
        var faulted = writer.State;
        var syncedWhileFaulted = writer.LastSynced;
        await TestWriters.WaitForAsync(
            () =>
            {
                (faulted, syncedWhileFaulted) = (writer.State, writer.LastSynced);
                return faulted.Status == AuditWriterStatus.Faulted;
            },
            () => $"{writer.State}");
        Assert.Equal($"cannot force {_folder.FirstLogPath} to disk (AUD-10): Input/output error", faulted.Reason);
        Assert.Equal(1, syncedWhileFaulted!.Seq);

        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(2, writer.LastSynced!.Seq);
        Assert.Equal(1, log.SyncCount);
        Assert.Equal(3, (await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)).Seq);
        Assert.Equal("chain_start,gateway_start,test,test", Types(ReadChain(_folder.FirstLogPath)));
    }

    private async Task<AuditWriter> StartAsync(Action<string>? checkWritable = null) =>
        await TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            _time,
            openLog: path => _log = new ControlledStream(path),
            checkWritable: checkWritable));

    private static async Task<AuditAppendResult> AppendAsync(AuditWriter writer, string type)
    {
        var result = await writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken);
        Assert.True(result.IsWritten, $"{result.Status}");
        return result;
    }

    // The writer computes its waits from the clock, so the clock may move only once it waits on a timer at that time.
    private async Task WaitUntilWaitingAsync(TimeSpan at) =>
        await TestWriters.WaitForAsync(() => _time.HasTimerDueAt(at), () => $"no timer due at {at}");
}
