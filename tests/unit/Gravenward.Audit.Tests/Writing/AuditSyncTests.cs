using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-10. Entries are forced to disk together, at most a second after they were written even when no more come,
// at once after a start, and when the writer stops; LastSynced names the newest one (ANC-6). A failed sync is recorded
// by the recovery after it (section 7.6). The clock and its timers move only when a test moves them, and the log stream
// counts the syncs.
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

    // Owner-required (section 7.6, write errors): a sync that fails is a write error: faulted, then ready again once a
    // retry has reopened the log file. The entry was written before the sync, so its caller heard it was written
    // (AUD-10). After the failure the system may have dropped its pages, so it is never recorded as synced: LastSynced
    // stays at the last good sync while the writer is faulted. The recovery records the failure in chain_recovered with
    // reason fsync_failed and last_synced_seq, the seq LastSynced named before the failure, and forces it to disk at once
    // as every recovery does; LastSynced then names that entry, written after the failure, and never the entry before it.
    [Fact]
    public async Task SyncThatFailsFaultsTheWriterUntilARetryRecoversAndRecordsIt()
    {
        await using var writer = await StartAsync(retryInterval: _second);
        var failing = _log!;
        var syncedBefore = writer.LastSynced!;
        Assert.Equal(1, syncedBefore.Seq);
        failing.SyncFault = new IOException("Input/output error");

        var lost = await AppendAsync(writer, "test");
        Assert.Equal(2, lost.Seq);
        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        Assert.Equal($"cannot force {_folder.FirstLogPath} to disk (AUD-10): Input/output error", writer.State.Reason);
        Assert.Equal(syncedBefore, writer.LastSynced);

        await WaitUntilWaitingAsync(2 * _second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        var recovered = _log!;
        Assert.NotSame(failing, recovered);
        Assert.True(failing.IsDisposed);
        Assert.Equal(1, failing.SyncCount);
        Assert.Equal(1, recovered.SyncCount);

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,chain_recovered", Types(entries));
        Assert.Equal(lost.Hash, Text(entries[2], "hash"));
        var record = entries[3];
        Assert.Equal("hash,instance_id,last_synced_seq,prev_hash,reason,seq,ts,type,v", Joined(Names(record)));
        Assert.Equal("fsync_failed", Text(record, "reason"));
        Assert.Equal(syncedBefore.Seq, Number(record, "last_synced_seq"));
        Assert.Equal(lost.Hash, Text(record, "prev_hash"));
        Assert.Equal(
            new AuditSyncPoint(Text(record, "instance_id"), 3, Text(record, "hash"), Text(record, "ts")),
            writer.LastSynced);

        // A new entry is synced within a second of the recovery's sync, as any entry is.
        var after = await AppendAsync(writer, "test");
        Assert.Equal(4, after.Seq);
        await WaitUntilWaitingAsync(3 * _second);
        Assert.Equal(3, writer.LastSynced!.Seq);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.LastSynced!.Seq == 4, () => $"LastSynced {writer.LastSynced}");
        Assert.Equal(after.Hash, writer.LastSynced!.Hash);
        Assert.Equal(2, recovered.SyncCount);
        Assert.Equal("chain_start,gateway_start,test,chain_recovered,test", Types(ReadChain(_folder.FirstLogPath)));

        // Recorded once: a later start finds nothing more to record.
        await writer.DisposeAsync();
        await TestWriters.RunOnceAsync(_folder.Root);
        Assert.Single(ReadChain(_folder.FirstLogPath), entry => Text(entry, "type") == "chain_recovered");
    }

    // Section 7.6: only a failed fsync is recorded. A write that fails, with the entries before it then synced as the log
    // file is closed, recovers without a chain_recovered entry.
    [Fact]
    public async Task WriteFailureWithoutAFailedSyncRecoversWithoutRecordingOne()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync(retryInterval: _second);
        var failing = _log!;
        var test = await AppendAsync(writer, "test");
        failing.Fault = new IOException("No space left on device");
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
            await writer.AppendAsync(new JsonObject { ["type"] = "lost" }, cancellationToken));

        await TestWriters.WaitForAsync(() => failing.IsDisposed, () => "the log file is still open");
        Assert.Equal(2, failing.SyncCountWhenDisposed);
        Assert.Equal(test.Hash, writer.LastSynced!.Hash);

        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(0, _log!.SyncCount);
        Assert.Equal(3, (await AppendAsync(writer, "after")).Seq);
        Assert.Equal("chain_start,gateway_start,test,after", Types(ReadChain(_folder.FirstLogPath)));
    }

    // Section 7.6, the order of one recovery's entries: file_rotated into an empty highest file first, then the
    // chain_recovered for the failed fsync, then one for each partly written line moved, in file order. While the writer
    // is faulted after a failed sync, the test leaves what a crash part way through a rotation would: part of a line at
    // the end of audit-000001.jsonl and an empty audit-000002.jsonl.
    [Fact]
    public async Task RecoveryWritesFileRotatedThenTheFsyncFailureThenThePartialLines()
    {
        await using var writer = await StartAsync(retryInterval: _second);
        var failing = _log!;
        failing.SyncFault = new IOException("Input/output error");
        var lost = await AppendAsync(writer, "test");
        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        await WaitUntilWaitingAsync(2 * _second);
        Assert.True(failing.IsDisposed);
        var partial = "{\"hash\":\"0f8f"u8.ToArray();
        _folder.AppendBytes("audit-000001.jsonl", partial);
        _folder.WriteBytes("audit-000002.jsonl", []);

        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");

        Assert.Equal(partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
        var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("file_rotated,chain_recovered,chain_recovered", Types(second));
        Assert.Equal(lost.Hash, Text(second[0], "old_last_hash"));
        Assert.Equal("fsync_failed", Text(second[1], "reason"));
        Assert.Equal(1L, Number(second[1], "last_synced_seq"));
        Assert.Equal("partial_line", Text(second[2], "reason"));
        Assert.Equal("audit-000001.jsonl.partial", Text(second[2], "partial_file"));
        Assert.Equal(partial.Length, Number(second[2], "partial_bytes"));
        Assert.Equal(
            "chain_start,gateway_start,test,file_rotated,chain_recovered,chain_recovered",
            Types(ReadFolderChain(_folder.Root)));
    }

    // QA (section 7.6): the fsync failure stays owed when the recovery that is to record it fails to write. Here that
    // write fails part way; the next retry moves the part aside and writes one chain_recovered for the failed fsync, then
    // one for the moved line.
    [Fact]
    public async Task FsyncFailureIsRecordedByTheNextRetryWhenTheRecoveryWriteFails()
    {
        var opens = 0;
        Stream OpenLog(string path)
        {
            var stream = new ControlledStream(path);
            if (Interlocked.Increment(ref opens) == 2)
            {
                stream.FailPartWay(20, new IOException("No space left on device"));
            }

            _log = stream;
            return stream;
        }

        await using var writer = await TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            _time,
            openLog: OpenLog,
            retryInterval: _second));
        _log!.SyncFault = new IOException("Input/output error");
        await AppendAsync(writer, "test");
        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");

        // The first retry fails to write its chain_recovered and faults again.
        await WaitUntilWaitingAsync(2 * _second);
        _time.Advance(_second);
        await WaitUntilWaitingAsync(3 * _second);
        Assert.Equal(2, Volatile.Read(ref opens));
        Assert.Equal($"cannot write to {_folder.FirstLogPath}: No space left on device", writer.State.Reason);
        Assert.Equal("chain_start,gateway_start,test", Types(ReadEntries(_folder.FirstLogPath, out var left)));
        Assert.Equal(20, left.Length);

        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,chain_recovered,chain_recovered", Types(entries));
        Assert.Equal("fsync_failed", Text(entries[3], "reason"));
        Assert.Equal(1L, Number(entries[3], "last_synced_seq"));
        Assert.Equal("partial_line", Text(entries[4], "reason"));
        Assert.Equal(20L, Number(entries[4], "partial_bytes"));
        Assert.Equal(20, _folder.ReadBytes("audit-000001.jsonl.partial").Length);
    }

    // Section 7.6: when the writer has synced nothing in this run because its start sync failed, last_synced_seq is the
    // last complete entry the folder held at the start. A new chain held none, so the field is left out (never null).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailedStartSyncIsRecordedWithTheLastEntryOnDiskAtTheStart(bool existingChain)
    {
        if (existingChain)
        {
            await TestWriters.RunOnceAsync(_folder.Root);
        }

        var opens = 0;
        Stream OpenLog(string path)
        {
            var stream = new ControlledStream(path);
            if (Interlocked.Increment(ref opens) == 1)
            {
                stream.SyncFault = new IOException("Input/output error");
            }

            _log = stream;
            return stream;
        }

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, _time, openLog: OpenLog, retryInterval: _second),
            AuditWriterStatus.Faulted);
        Assert.Null(writer.LastSynced);

        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");

        var entries = ReadChain(_folder.FirstLogPath);
        var record = entries[^1];
        Assert.Equal("fsync_failed", Text(record, "reason"));
        if (existingChain)
        {
            Assert.Equal("chain_start,gateway_start,gateway_start,chain_recovered", Types(entries));
            Assert.Equal(1L, Number(record, "last_synced_seq"));
        }
        else
        {
            Assert.Equal("chain_start,gateway_start,chain_recovered", Types(entries));
            Assert.Equal("hash,instance_id,prev_hash,reason,seq,ts,type,v", Joined(Names(record)));
        }

        Assert.Equal(Number(record, "seq"), writer.LastSynced!.Seq);
    }

    // Sections 7.5 and 7.6 (Draft 34): a young chain whose start sync failed, and whose entries the share then dropped
    // (the failed fsync kept none of them, leaving a 0-byte audit-000001.jsonl, which finishes an unfinished first
    // start). The new chain that replaces it carries no fsync_failed record owed to the chain that is gone: the error
    // line audit_chain_lost covers the loss, and says that no entry of that chain had been forced to disk. The new
    // chain starts with chain_start at seq 0, and holds no entry for the loss (AUD-1).
    [Fact]
    public async Task FsyncFailureOfAChainWhoseEntriesWereDroppedIsNotCarriedIntoTheNewChain()
    {
        using var log = new TestLog();
        var opens = 0;
        Stream OpenLog(string path)
        {
            var stream = new ControlledStream(path);
            if (Interlocked.Increment(ref opens) == 1)
            {
                stream.SyncFault = new IOException("Input/output error");
            }

            _log = stream;
            return stream;
        }

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, _time, log: log, openLog: OpenLog, retryInterval: _second),
            AuditWriterStatus.Faulted);
        var instanceId = _folder.ReadText("instance_id");
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
        Assert.Null(writer.LastSynced);
        _folder.WriteBytes("audit-000001.jsonl", []);

        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");

        var entries = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start", Types(entries));
        Assert.All(entries, entry => Assert.False(entry.ContainsKey("last_synced_seq"), entry.ToJsonString()));
        Assert.Equal(instanceId, _folder.ReadText("instance_id"));
        Assert.Equal(1L, writer.GatewayStartSeq);
        var lost = Assert.Single(log.Records, record => record.EventName == "audit_chain_lost");
        Assert.Equal(LogLevel.Error, lost.Level);
        Assert.Contains(
            "(section 7.5); this gateway had forced no entry of it to disk. ", lost.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(log.Records, record => record.EventName == "audit_unfinished_first_start");
    }

    // Section 7.6: a new chain that kept the instance_id of the chain whose log files are gone (an unfinished first
    // start) starts again at seq 0, so a seq synced in the chain that is gone is no seq of it. A failed fsync in the
    // new chain before any of its entries was synced is recorded without last_synced_seq, never with the old chain's.
    [Fact]
    public async Task FsyncFailureInANewChainThatKeptTheInstanceIdNamesNoSeqOfTheChainThatIsGone()
    {
        var opens = 0;
        Stream OpenLog(string path)
        {
            var stream = new ControlledStream(path);
            if (Interlocked.Increment(ref opens) == 2)
            {
                stream.SyncFault = new IOException("Input/output error");
            }

            _log = stream;
            return stream;
        }

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, _time, openLog: OpenLog, retryInterval: _second));
        var syncedBefore = writer.LastSynced!;
        Assert.Equal(1L, syncedBefore.Seq);
        Assert.Equal(0L, syncedBefore.Generation);
        _folder.Delete("audit-000001.jsonl");
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(
            AuditAppendStatus.Failed,
            (await writer.AppendAsync(new JsonObject { ["type"] = "lost" }, TestContext.Current.CancellationToken))
                .Status);

        // The retry at 1 s starts the new chain, whose start sync fails; the one at 2 s records that.
        await WaitUntilWaitingAsync(_second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(
            () => writer.State.Reason?.StartsWith("cannot force", StringComparison.Ordinal) == true,
            () => $"{writer.State}");
        await WaitUntilWaitingAsync(2 * _second);
        _time.Advance(_second);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");

        // One valid chain in the folder, of the instance_id the chain that is gone had, and nothing of that chain.
        var entries = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start,chain_recovered", Types(entries));
        Assert.Equal("fsync_failed", Text(entries[2], "reason"));
        Assert.Equal("hash,instance_id,prev_hash,reason,seq,ts,type,v", Joined(Names(entries[2])));
        Assert.Equal(syncedBefore.InstanceId, Text(entries[0], "instance_id"));
        Assert.Equal(syncedBefore.InstanceId + "\n", _folder.ReadText("instance_id"));
        Assert.Equal("audit-000001.jsonl", Joined(LogFiles(_folder.Root).Select(path => Path.GetFileName(path))));
        var synced = writer.LastSynced!;
        Assert.Equal(2L, synced.Seq);
        Assert.Equal(1L, synced.Generation);
        Assert.Equal(syncedBefore.InstanceId, synced.InstanceId);
    }

    // QA (ANC-6): no sync is recorded after a failed one for the entries written before it, here a sync at a rotation:
    // neither the retry that reopens the file nor the stop records one, though both succeed. The retry records the
    // failure (section 7.6), and LastSynced moves on only to that chain_recovered, written and synced after the failure.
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
        Assert.Equal(3, writer.LastSynced!.Seq);

        await writer.DisposeAsync().AsTask().WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(3, writer.LastSynced!.Seq);
        Assert.Equal(1, failing.SyncCountWhenDisposed);
        Assert.Equal(1, _log!.SyncCountWhenDisposed);
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,chain_recovered", Types(entries));
        Assert.Equal(test.Hash, Text(entries[2], "hash"));
        Assert.Equal("fsync_failed", Text(entries[3], "reason"));
        Assert.Equal(1L, Number(entries[3], "last_synced_seq"));
        Assert.Equal(Text(entries[3], "hash"), writer.LastSynced.Hash);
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

    private static IEnumerable<string> Names(JsonObject entry) => entry.Select(member => member.Key).Order(StringComparer.Ordinal);

    // The writer computes its waits from the clock, so the clock may move only once it waits on a timer at that time.
    private async Task WaitUntilWaitingAsync(TimeSpan at) =>
        await TestWriters.WaitForAsync(() => _time.HasTimerDueAt(at), () => $"no timer due at {at}");
}
