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

    // A sync that fails is a write error: faulted, then ready again once a retry has reopened the log file. The entry was
    // written before the sync, so its caller heard it was written (AUD-10). After the failure the system may have dropped
    // its pages, so it is never recorded as synced: LastSynced stays at the last good sync, through the recovery, until
    // an entry written after it is synced (ANC-6).
    [Fact]
    public async Task SyncThatFailsFaultsTheWriterUntilARetryRecoversIt()
    {
        await using var writer = await StartAsync(retryInterval: _second);
        var failing = _log!;
        failing.SyncFault = new IOException("Input/output error");

        Assert.Equal(2, (await AppendAsync(writer, "test")).Seq);
        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        Assert.Equal($"cannot force {_folder.FirstLogPath} to disk (AUD-10): Input/output error", writer.State.Reason);
        Assert.Equal(1, writer.LastSynced!.Seq);

        await WaitUntilWaitingAsync(2 * _second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        var recovered = _log!;
        Assert.NotSame(failing, recovered);
        Assert.True(failing.IsDisposed);
        Assert.Equal(1, failing.SyncCount);
        Assert.Equal(0, recovered.SyncCount);
        Assert.Equal(1, writer.LastSynced!.Seq);

        // More than a second since the last good sync, so the new entry is synced at once.
        var after = await AppendAsync(writer, "test");
        Assert.Equal(3, after.Seq);
        await TestWriters.WaitForAsync(() => writer.LastSynced!.Seq == 3, () => $"LastSynced {writer.LastSynced}");
        Assert.Equal(after.Hash, writer.LastSynced!.Hash);
        Assert.Equal(1, recovered.SyncCount);
        Assert.Equal("chain_start,gateway_start,test,test", Types(ReadChain(_folder.FirstLogPath)));
    }

    // QA (ANC-6): no sync is recorded after a failed one for the entries written before it, here a sync at a rotation:
    // neither the retry that reopens the file nor the stop records one, though both succeed.
    [Fact]
    public async Task NoSyncIsRecordedForEntriesWrittenBeforeAFailedSync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync(retryInterval: _second, rotateBytes: 2000);
        var failing = _log!;
        var test = await AppendAsync(writer, "test");
        failing.SyncFault = new IOException("Input/output error");

        var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 2000) };
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await writer.AppendAsync(big, cancellationToken));
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.Equal(
            $"cannot start {_folder.PathOf("audit-000002.jsonl")} after audit-000001.jsonl (AUD-7): Input/output error",
            writer.State.Reason);
        Assert.Equal(1, writer.LastSynced!.Seq);

        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(1, writer.LastSynced!.Seq);

        await writer.DisposeAsync().AsTask().WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(1, writer.LastSynced!.Seq);
        Assert.Equal(1, failing.SyncCountWhenDisposed);
        Assert.Equal(0, _log!.SyncCountWhenDisposed);
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test", Types(entries));
        Assert.Equal(test.Hash, Text(entries[^1], "hash"));
    }

    // QA (AUD-10): a write that fails leaves the writer faulted, and the log file is closed for the retry; the entries
    // written before the fault are forced to disk before it is closed, so LastSynced names them.
    [Fact]
    public async Task EntriesWrittenBeforeAWriteFailureAreForcedToDiskBeforeTheLogIsClosed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync();
        var log = _log!;
        var test = await AppendAsync(writer, "test");
        Assert.Equal(1, log.SyncCount);

        log.Fault = new IOException("No space left on device");
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
            await writer.AppendAsync(new JsonObject { ["type"] = "lost" }, cancellationToken));

        await TestWriters.WaitForAsync(() => log.IsDisposed, () => "the log file is still open");
        Assert.Equal(2, log.SyncCountWhenDisposed);
        var entry = ReadChain(_folder.FirstLogPath)[^1];
        Assert.Equal(new AuditSyncPoint(Text(entry, "instance_id"), 2, test.Hash!, Text(entry, "ts")), writer.LastSynced);
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
    }

    // QA (AUD-10): a writer that fails for good forces what it has written to disk before it stops writing; here the
    // rotation past audit-999999.jsonl, the last file there can be.
    [Fact]
    public async Task FailedWriterForcesItsWrittenEntriesToDiskFirst()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-999999.jsonl");
        await using var writer = await StartAsync(rotateBytes: 2000);
        var log = _log!;
        var test = await AppendAsync(writer, "test");
        Assert.Equal(3, test.Seq);
        Assert.Equal(1, log.SyncCount);

        var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 2000) };
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await writer.AppendAsync(big, cancellationToken));

        Assert.Equal(AuditWriterStatus.Failed, writer.State.Status);
        Assert.Equal(
            $"{_folder.PathOf("audit-999999.jsonl")} has reached the rotation size and no log file can follow it (AUD-7)",
            writer.State.Reason);
        Assert.Equal(2, log.SyncCount);
        Assert.Equal(3, writer.LastSynced!.Seq);
        Assert.Equal(test.Hash, writer.LastSynced.Hash);
        Assert.False(log.IsDisposed);

        await writer.DisposeAsync().AsTask().WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(2, log.SyncCountWhenDisposed);
        Assert.Equal("chain_start,gateway_start,gateway_start,test", Types(ReadChain(_folder.PathOf("audit-999999.jsonl"))));
    }

    private async Task<AuditWriter> StartAsync(
        Action<string>? checkWritable = null,
        TimeSpan? retryInterval = null,
        long? rotateBytes = null) =>
        await TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            _time,
            openLog: path => _log = new ControlledStream(path),
            rotateBytes: rotateBytes,
            retryInterval: retryInterval,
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
