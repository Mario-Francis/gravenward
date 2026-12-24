using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T21, AUD-13 and section 7.5: the owner record guards the chain where operating-system locks do not reach across
// hosts. A start with no record, or after a clean stop, which removes it, goes on at once. Another gateway's record is
// watched by the writer's own clock and taken over only once it has not changed for 30 s, then read back two intervals
// later. The holder heartbeats at once once it holds the record and reads it back before each heartbeat; once it is
// not its own the holder stops writing at once and acts as a starting gateway (Draft 32): it waits, takes the record
// over once it has not changed for 30 s, and reads the chain again from the last line on disk before it writes. A
// heartbeat that takes an interval or more faults it until it has taken the record again. Failed reads and writes of
// the record are tried again for ever. Another gateway is played by the test, which writes the record, and the lines
// of its writer, as one would; the clock is a fake one the test moves.
public sealed class AuditOwnerTests : IDisposable
{
    private static readonly TimeSpan _second = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan _heartbeat = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan _stale = TimeSpan.FromSeconds(30);
    private static readonly Guid _boot = Guid.Parse("1f0e2d3c-4b5a-4968-8776-a5b4c3d2e1f0");
    private static readonly Guid _other = Guid.Parse("8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f");
    private static readonly Guid _third = Guid.Parse("2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d");

    private readonly TestAuditFolder _folder = new();
    private readonly FakeTime _time = new();
    private readonly TestLog _log = new();
    private ControlledStream? _stream;

    private string OwnerPath => _folder.PathOf(AuditFolder.OwnerFileName);

    public void Dispose()
    {
        // The writer owns and closes the log stream; a second Dispose does nothing.
        _stream?.Dispose();
        _log.Dispose();
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    // A first start creates the record and goes on at once, after a heartbeat (counter 1): the clock never moves here,
    // so a wait would never end.
    [Fact]
    public async Task EmptyFolderTakesTheRecordAtOnceAndACleanStopRemovesIt()
    {
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            Assert.Equal(_boot, writer.BootId);
            Assert.Equal(TimeSpan.Zero, _time.Elapsed);
            Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
            Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
            Assert.Empty(_log.Lines);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.False(File.Exists(OwnerPath), "a clean stop left the owner record");
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // Section 7.5: only a restart after a crash waits. After a clean stop there is no record, so the next start does
    // not.
    [Fact]
    public async Task RestartAfterACleanStopDoesNotWait()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        Assert.False(File.Exists(OwnerPath));

        await using var writer = await TestWriters.StartAsync(Options());

        Assert.Equal(TimeSpan.Zero, _time.Elapsed);
        Assert.Empty(_log.Lines);
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // A boot ID is new for each writer, so a record of its own is found only through the test seam; it is kept.
    [Fact]
    public async Task OwnRecordIsKept()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_boot, 7));

        await using var writer = await TestWriters.StartAsync(Options());

        Assert.Equal(TimeSpan.Zero, _time.Elapsed);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 8), ReadRecord());
        await AdvanceToTimerAsync(_heartbeat);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 9));
    }

    // Every 5 seconds the holder reads the record back and writes it with the counter one higher.
    [Fact]
    public async Task HeartbeatRaisesTheCounterEveryInterval()
    {
        await using var writer = await TestWriters.StartAsync(Options());

        for (var beat = 1; beat <= 3; beat++)
        {
            await AdvanceToTimerAsync(beat * _heartbeat);
            await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, beat + 1));
        }

        Assert.True(writer.State.IsReady);
        Assert.Empty(_log.Lines);
    }

    // A record whose counter keeps moving is a live holder: the writer never takes the folder over, never reads or
    // writes anything else in it, and says why once.
    [Fact]
    public async Task ForeignRecordThatKeepsChangingKeepsTheWriterWaiting()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 0));
        var writer = new AuditWriter(Options());
        try
        {
            writer.Start();
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");

            // A minute, the record moved on every 5 seconds as a live holder's heartbeat would.
            for (var counter = 1L; _time.Elapsed < TimeSpan.FromMinutes(1); counter++)
            {
                AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, counter));
                await StepAsync(5);
            }

            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.False(writer.State.IsReady);
            Assert.False(writer.Started.IsCompleted);
            Assert.True(AuditOwnerRecord.TryParse(ReadRecord(), out var holder, out _));
            Assert.Equal(_other, holder);
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.NotReady),
                await writer.AppendAsync(new JsonObject { ["type"] = "test" }, TestContext.Current.CancellationToken));
            Assert.Equal("gravenward.lock,gravenward.owner", Joined(_folder.FileNames()));
            var waiting = Assert.Single(_log.Records);
            Assert.Equal(LogLevel.Warning, waiting.Level);
            Assert.Equal("audit_owner_held_elsewhere", waiting.EventName);
            Assert.Equal(
                $"the owner record {OwnerPath} holds another gateway's record (boot ID {_other}; this gateway's boot "
                    + $"ID is {_boot}); not ready until it has not changed for 30 s (AUD-13)",
                waiting.Message);
            Assert.Equal($"the owner record {OwnerPath} holds another gateway's record (AUD-13)", writer.State.Reason);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        // Not this writer's, so the stop leaves it.
        Assert.True(File.Exists(OwnerPath));
        Assert.Equal(AuditWriterStatus.Stopped, (await writer.Started).Status);
    }

    // A record that has not changed for 30 s by the writer's own clock, a crashed holder's, is taken over: the writer
    // writes its own, reads it back 10 s later and only then opens the chain, 40 s after it first read the record.
    // Bytes that are not a record at all (as a write cut short would leave) count as another gateway's record.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ForeignRecordUnchangedForThirtySecondsIsTakenOver(bool cutShort)
    {
        var foreign = cutShort
            ? Encoding.ASCII.GetBytes("gravenward-owner v1 boot_id=8d3c1f2e-5b6a")
            : AuditOwnerRecord.Format(_other, 41);
        _folder.WriteBytes(AuditFolder.OwnerFileName, foreign);
        await using var writer = new AuditWriter(Options());
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");

        // At 29 s nothing has happened yet; at 30 s the writer writes its record over the stale one.
        await StepAsync(29);
        Assert.Equal(foreign, ReadRecord());
        await StepAsync(1);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 0));
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.False(File.Exists(_folder.FirstLogPath));

        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

        Assert.Equal(TimeSpan.FromSeconds(40), _time.Elapsed);
        var state = await writer.Started.WaitAsync(TestWriters.Timeout, TestContext.Current.CancellationToken);
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
        var holder = cutShort ? "bytes that are not a record" : $"boot ID {_other}";
        Assert.Equal(
            $"the owner record {OwnerPath} holds another gateway's record ({holder}; this gateway's boot ID is "
                + $"{_boot}); not ready until it has not changed for 30 s (AUD-13)"
                + $"|the owner record {OwnerPath} has not changed for 30 s: taking the audit folder over, and reading "
                + "the record back in 10 s (AUD-13)"
                + $"|took the owner record {OwnerPath}",
            string.Join("|", _log.Lines));

        // The first heartbeat comes at once after the read back, before the chain is opened.
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
        Assert.True(writer.State.IsReady);
    }

    // Two gateways took the stale record over at about the same time: the one whose record was written over sees that
    // when it reads its record back, stays not ready and watches the record again, from the start.
    [Fact]
    public async Task RecordWrittenByAnotherGatewayDuringTheTakeoverStartsTheWaitOver()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 3));
        await using var writer = new AuditWriter(Options());
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepAsync(30);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 0));

        // The other gateway's takeover lands after this one's.
        var winner = AuditOwnerRecord.Format(_third, 0);
        AuditOwnerRecord.Write(OwnerPath, winner);
        await StepAsync(10);
        await TestWriters.WaitForAsync(
            () => _log.Lines.Count == 3, () => $"{_log.Lines.Count} log lines:\n{_log}");

        Assert.Equal(
            $"another gateway wrote or removed the owner record {OwnerPath} during the takeover (it holds boot ID "
                + $"{_third}); still not ready, and watching the record again (AUD-13)",
            _log.Lines[^1]);
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Equal(winner, ReadRecord());
        Assert.False(File.Exists(_folder.FirstLogPath));

        // Had the winner crashed at once, its record would be stale 30 s from the read back.
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

        Assert.Equal(TimeSpan.FromSeconds(80), _time.Elapsed);
        Assert.Equal("took the owner record " + OwnerPath, _log.Lines[^1]);
    }

    // Draft 32: the holder reads the record back before each heartbeat. Another boot ID there means another gateway has
    // taken the folder over: the writer stops writing at once, says why, and leaves the record alone. It then acts as a
    // starting gateway: not ready while the other gateway's counter moves, and once the record has not changed for 30 s
    // it takes it over, reads it back 10 s later and, before it writes, reads the chain again from the last line on
    // disk. The other gateway's writer appended entries meanwhile, so the new gateway_start follows them, linked to
    // their last hash, and the folder is one chain.
    [Fact]
    public async Task HolderThatFindsAnotherBootIdStopsWritingAndTakesOverOnceTheRecordIsStale()
    {
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
            AppendAsOtherWriter("other_1", "other_2");
            var logBefore = _folder.ReadBytes("audit-000001.jsonl");

            // The sync a second after the entry, then the heartbeat at 5 s, and the first read of the wait at once.
            await AdvanceToTimerAsync(_second);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => _time.HasTimerDueAt(TimeSpan.FromSeconds(6)), () => $"{writer.State}; {_log}");

            var reason = $"the owner record {OwnerPath} no longer holds this gateway's record (it holds boot ID "
                + $"{_other}): another gateway may have taken over the audit folder, so this one (boot ID {_boot}) "
                + "has stopped writing; not ready until it has taken the record again as a starting gateway does, and "
                + "then it reads the chain again from the last line on disk (AUD-13)";
            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.Equal($"the owner record {OwnerPath} holds another gateway's record (AUD-13)", writer.State.Reason);
            Assert.Equal("audit_owner_lost,audit_owner_held_elsewhere", Events());
            Assert.Equal(LogLevel.Warning, _log.Records[0].Level);
            Assert.Equal($"not ready: {reason}", _log.Lines[0]);

            // The other gateway's heartbeat goes on until 20 s; the writer never writes meanwhile.
            for (var counter = 1L; _time.Elapsed < TimeSpan.FromSeconds(25); counter++)
            {
                AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, counter));
                await StepAndSettleAsync(5);
                Assert.False(writer.State.IsReady, $"ready at {_time.Elapsed}");
            }

            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), await AppendAsync(writer, "refused"));
            Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Equal(AuditOwnerRecord.Format(_other, 4), ReadRecord());

            // Last seen to change at 21 s: stale at 51 s, written then, read back at 61 s.
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));
            await WaitForEventAsync("audit_owner_rejoined");

            Assert.Equal(TimeSpan.FromSeconds(61), _time.Elapsed);
            Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
            Assert.Equal(5L, writer.GatewayStartSeq);
            Assert.Equal(
                "audit_owner_lost,audit_owner_held_elsewhere,audit_owner_stale,audit_owner_taken,audit_owner_rejoined",
                Events());
            Assert.Equal(
                $"holds the owner record {OwnerPath} again: read the chain again from the last line of "
                    + $"{_folder.FirstLogPath} on disk and wrote gateway_start at seq 5 (AUD-13)",
                _log.Lines[^1]);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        // One chain: seq up by one and each prev_hash the hash before it, across both writers' lines.
        var chain = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,before,other_1,other_2,gateway_start,after", Types(chain));
        Assert.Equal(Text(chain[4], "hash"), Text(chain[5], "prev_hash"));
        Assert.False(File.Exists(OwnerPath), "the clean stop left the record it had taken again");
    }

    // A holder paused past the stale time (as by SIGSTOP) may have been taken over meanwhile: when it runs again, the
    // heartbeat is overdue and comes before anything it writes, so an entry that arrives then is never written, and the
    // writer waits for the record as a starting gateway does.
    [Fact]
    public async Task PausedHolderThatWasTakenOverWritesNothingWhileTheOtherHoldsTheRecord()
    {
        await using var writer = await TestWriters.StartAsync(Options());
        var logBefore = _folder.ReadBytes("audit-000001.jsonl");

        // Paused for 45 s, during which another gateway found the record stale and took the folder over.
        AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
        _time.Advance(TimeSpan.FromSeconds(45));
        var result = await AppendAsync(writer, "late");

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), result);
        await TestWriters.WaitForAsync(
            () => _log.Records.Any(record => record.EventName == "audit_owner_held_elsewhere"), () => $"{_log}");
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Contains("no longer holds this gateway's record", _log.Lines[0], StringComparison.Ordinal);

        // The other gateway's heartbeat goes on: a minute later the writer still waits and has written nothing.
        for (var counter = 1L; _time.Elapsed < TimeSpan.FromSeconds(105); counter++)
        {
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, counter));
            await StepAndSettleAsync(5);
        }

        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
        Assert.Equal(AuditOwnerRecord.Format(_other, 12), ReadRecord());
        Assert.Equal("audit_owner_lost,audit_owner_held_elsewhere", Events());
    }

    // Entries queued while the writer was still ready, and not yet written when it found another gateway's record, are
    // answered as not ready and never written, also not after it has taken the record again.
    [Fact]
    public async Task EntriesQueuedBeforeTheWriterStoppedAreNeverWritten()
    {
        await using var writer = await TestWriters.StartAsync(Options());
        _stream!.Hold();
        var writing = AppendAsync(writer, "written");
        await _stream.WriteWaiting.WaitAsync(TestWriters.Timeout, TestContext.Current.CancellationToken);
        Task<AuditAppendResult>[] queued = [AppendAsync(writer, "queued_1"), AppendAsync(writer, "queued_2")];

        // The write hangs past the heartbeat, during which another gateway takes the folder over.
        AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
        _time.Advance(_heartbeat);
        _stream.Release();

        Assert.True((await writing).IsWritten);
        foreach (var entry in queued)
        {
            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), await entry);
        }

        // The other gateway crashed at once: the record is stale 30 s from the first read, and taken 10 s later.
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

        Assert.Equal(TimeSpan.FromSeconds(45), _time.Elapsed);
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        Assert.Equal(
            "chain_start,gateway_start,written,gateway_start,after", Types(ReadChain(_folder.FirstLogPath)));
    }

    // Draft 32: a record that is gone is not this writer's either, so the holder stops writing; as a starting gateway
    // that finds no record, it then creates the record and goes on at once, after reading the chain again from disk.
    [Fact]
    public async Task HolderWhoseRecordIsGoneStopsWritingAndCreatesItAgain()
    {
        await using var writer = await TestWriters.StartAsync(Options());
        _folder.Delete(AuditFolder.OwnerFileName);

        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(
            () => _log.Records.Any(record => record.EventName == "audit_owner_rejoined"), () => $"{_log}");

        Assert.Equal(_heartbeat, _time.Elapsed);
        Assert.True(writer.State.IsReady, $"{writer.State}");
        Assert.StartsWith(
            $"not ready: the owner record {OwnerPath} is gone: ", _log.Lines[0], StringComparison.Ordinal);
        Assert.Equal("audit_owner_lost,audit_owner_rejoined", Events());
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // A stop that has begun (gateway_stop asked for, OPS-3) while the writer waits for the record after another gateway
    // took it over: gateway_stop is not written, and the writer never takes the record, even once it is stale, so
    // nothing follows the other writer's entries from this one.
    [Fact]
    public async Task WriterThatStoppedWritingNeverWritesTheLastEntryOrTakesTheRecordAfterIt()
    {
        var writer = await TestWriters.StartAsync(Options());
        var taken = AuditOwnerRecord.Format(_other, 0);
        try
        {
            AuditOwnerRecord.Write(OwnerPath, taken);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => _time.HasTimerDueAt(TimeSpan.FromSeconds(6)), () => $"{writer.State}; {_log}");
            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);

            var last = await writer.AppendLastAsync(
                new JsonObject { ["type"] = "gateway_stop" }, TestContext.Current.CancellationToken);

            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), last);

            // At its next poll the writer stops watching the record and only waits for the stop, on no timer of the
            // clock; a minute later, long past the stale time, it has taken nothing.
            await StepAsync(1);
            await TestWriters.WaitForAsync(
                () => _time.PendingTimerCount == 0, () => $"the writer still waits on a timer at {_time.Elapsed}");
            _time.Advance(TimeSpan.FromMinutes(1));
            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.Equal(taken, ReadRecord());
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal(taken, ReadRecord());
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // The writer still holds the folder while it is faulted, so the heartbeat goes on between its retries.
    [Fact]
    public async Task FaultedWriterKeepsTheHeartbeat()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await TestWriters.StartAsync(Options(retryInterval: TimeSpan.FromMinutes(1)));
        _stream!.Fault = new IOException("No space left on device");
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
            await writer.AppendAsync(new JsonObject { ["type"] = "lost" }, cancellationToken));
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);

        for (var beat = 1; beat <= 2; beat++)
        {
            await AdvanceToTimerAsync(beat * _heartbeat);
            await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, beat + 1));
        }

        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
    }

    // QA 2: a heartbeat that takes a whole interval from before its read back to after its forced write (an SMB stall,
    // or a pause between the two) may have written over another gateway's takeover, which reads its record back two
    // intervals after writing it. The writer is faulted, not failed: it writes nothing, and at the retry takes the
    // record again as a takeover does, writing it, waiting two intervals and reading it back. With no other gateway
    // the record is still its own, and it is ready again (AUD-9); the last line on disk is still its own, so it writes
    // no gateway_start (Draft 33).
    [Fact]
    public async Task SlowHeartbeatFaultsTheWriterUntilItHasTakenTheRecordAgain()
    {
        var slow = 0;
        await using var writer = await TestWriters.StartAsync(Options(beforeOwnerRecord: operation =>
        {
            // The share stalls for 5 s on the heartbeat's write.
            if (operation == AuditOwnerOperation.Write && Interlocked.Exchange(ref slow, 0) == 1)
            {
                _time.Advance(_heartbeat);
            }
        }));
        Assert.True((await AppendAsync(writer, "before")).IsWritten);
        Volatile.Write(ref slow, 1);

        // The sync a second after the entry, then the heartbeat at 5 s, written at 10 s.
        await AdvanceToTimerAsync(_second);
        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");

        var reason = $"the owner record {OwnerPath} took 5 s to read back and write, long enough for another "
            + "gateway's takeover to have been written over; nothing is written until this gateway has taken the "
            + "record again (AUD-13)";
        Assert.Equal(reason, writer.State.Reason);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "during"));

        // The retry at 15 s writes the record, reads it back at 25 s, and only then opens the chain again.
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
        await WaitForEventAsync("audit_ready_again");

        Assert.Equal(TimeSpan.FromSeconds(25), _time.Elapsed);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 5), ReadRecord());
        Assert.True((await AppendAsync(writer, "after")).IsWritten);

        // No other writer wrote meanwhile: the last line on disk was this writer's, so no gateway_start is added, and
        // the folder holds one valid chain.
        Assert.Equal(1L, writer.GatewayStartSeq);
        Assert.Equal("chain_start,gateway_start,before,after", Types(ReadFolderChain(_folder.Root)));
        Assert.Equal(
            $"not ready: {reason}; trying again every 5 s (AUD-9)"
                + $"|taking the owner record {OwnerPath} again: written, and read back in 10 s before anything "
                + "more is written (AUD-13)"
                + $"|took the owner record {OwnerPath}"
                + "|ready again: the audit folder is writable and the chain is open (AUD-9)",
            string.Join("|", _log.Lines));
    }

    // Had the slow heartbeat written over a takeover, the other gateway, now the holder, writes its record again at its
    // next heartbeat, which the read back after the retake's wait finds: this writer stops writing at once, leaves the
    // other gateway's record alone and acts as a starting gateway. Here the other gateway then crashes: its record is
    // stale 30 s after the read back, and taken over 10 s later.
    [Fact]
    public async Task SlowHeartbeatThenAnotherBootIdStopsTheWriterUntilTheRecordIsStale()
    {
        var slow = 0;
        var writer = await TestWriters.StartAsync(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Write && Interlocked.Exchange(ref slow, 0) == 1)
            {
                _time.Advance(_heartbeat);
            }
        }));
        var taken = AuditOwnerRecord.Format(_other, 1);
        try
        {
            Volatile.Write(ref slow, 1);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
            var logBefore = _folder.ReadBytes("audit-000001.jsonl");

            // The retake's write at 15 s, then the other gateway's heartbeat during its wait.
            await AdvanceToTimerAsync(TimeSpan.FromSeconds(15));
            await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 4));
            AuditOwnerRecord.Write(OwnerPath, taken);
            await AdvanceToTimerAsync(TimeSpan.FromSeconds(25));
            await TestWriters.WaitForAsync(
                () => _time.HasTimerDueAt(TimeSpan.FromSeconds(26)), () => $"{writer.State}; {_log}");

            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.Equal(
                $"not ready: the owner record {OwnerPath} no longer holds this gateway's record (it holds boot ID "
                    + $"{_other}): another gateway may have taken over the audit folder, so this one (boot ID {_boot}) "
                    + "has stopped writing; not ready until it has taken the record again as a starting gateway does, "
                    + "and then it reads the chain again from the last line on disk (AUD-13)",
                _log.Records.Single(record => record.EventName == "audit_owner_lost").Message);
            Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Equal(taken, ReadRecord());

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

            Assert.Equal(TimeSpan.FromSeconds(65), _time.Elapsed);
            Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // QA 2: a heartbeat that falls due while a batch is being made comes before the batch's write, not only before the
    // batch: here the clock moves past the heartbeat while the entry is formatted, and another gateway has taken over
    // meanwhile, so the entry is never written, and the writer waits for the record.
    [Fact]
    public async Task HeartbeatThatFallsDueDuringABatchComesBeforeItsWrite()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var taken = AuditOwnerRecord.Format(_other, 0);
        var time = new JumpingTime(_time);
        await using var writer = await TestWriters.StartAsync(Options(time: time));
        var logBefore = _folder.ReadBytes("audit-000001.jsonl");
        time.BeforeNextUtcNow = () =>
        {
            _time.Advance(_heartbeat);
            AuditOwnerRecord.Write(OwnerPath, taken);
        };

        var result = await writer.AppendAsync(new JsonObject { ["type"] = "late" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), result);
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Contains($"(it holds boot ID {_other})", _log.Lines[0], StringComparison.Ordinal);
        Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
        Assert.Equal(taken, ReadRecord());
    }

    // A heartbeat whose read (or write) of the record fails faults the writer, which tries again at each retry,
    // heartbeat first, and is ready again once the record can be read, with its own record still there.
    [Fact]
    public async Task HolderWhoseRecordCannotBeReadIsFaultedUntilItCanBe()
    {
        var failing = 0;
        var failedReads = 0;
        await using var writer = await TestWriters.StartAsync(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Read && Volatile.Read(ref failing) == 1)
            {
                Interlocked.Increment(ref failedReads);
                throw new IOException("Input/output error");
            }
        }));
        Volatile.Write(ref failing, 1);

        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        var reason = $"cannot read or write the owner record {OwnerPath}: Input/output error";
        Assert.Equal(reason, writer.State.Reason);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "during"));

        // The retry at 10 s fails too; the one at 15 s finds the record readable.
        await AdvanceToTimerAsync(TimeSpan.FromSeconds(10));
        await TestWriters.WaitForAsync(
            () => Volatile.Read(ref failedReads) == 2 && _time.HasTimerDueAt(TimeSpan.FromSeconds(15)),
            () => $"{failedReads} failed reads; the clock is at {_time.Elapsed}");
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Volatile.Write(ref failing, 0);
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

        Assert.Equal(TimeSpan.FromSeconds(15), _time.Elapsed);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 2), ReadRecord());
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        Assert.Equal(
            $"not ready: {reason}; trying again every 5 s (AUD-9)"
                + "|ready again: the audit folder is writable and the chain is open (AUD-9)",
            string.Join("|", _log.Lines));
    }

    // QA 2: while a starting writer takes the record, a read or create that fails (an SMB share refusing an open for a
    // moment, or a record that a clean stop removed and the server has not let go of yet) is tried again at the next
    // poll; the writer stays not ready meanwhile, and one failure is not logged (Draft 32 logs after 30 in a row).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailureWhileTakingTheRecordIsTriedAgain(bool create)
    {
        var failing = create ? AuditOwnerOperation.Create : AuditOwnerOperation.Read;
        var fails = 1;
        await using var writer = new AuditWriter(Options(beforeOwnerRecord: operation =>
        {
            if (operation == failing && Interlocked.Exchange(ref fails, 0) == 1)
            {
                throw new IOException("Input/output error");
            }
        }));
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");

        Assert.Equal(
            $"cannot read or write the owner record {OwnerPath}: Input/output error; trying again (AUD-13)",
            writer.State.Reason);
        Assert.False(writer.State.IsReady);
        await StepUntilReadyAsync(writer, TimeSpan.FromSeconds(10));

        Assert.Equal(_second, _time.Elapsed);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
        Assert.Empty(_log.Records);
    }

    // A time when the record could not be read never counts toward the 30 s: the watch starts over from the next good
    // read. Here reads fail from 21 s to 23 s, so the record is stale only at 54 s and taken at 64 s, not at 40 s.
    [Fact]
    public async Task FailedReadsStartTheStaleWaitOver()
    {
        var fails = 0;
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 5));
        await using var writer = new AuditWriter(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Read && Interlocked.Decrement(ref fails) >= 0)
            {
                throw new UnauthorizedAccessException("Access to the path is denied.");
            }
        }));
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepAsync(20);
        await TestWriters.WaitForAsync(
            () => _time.HasTimerDueAt(TimeSpan.FromSeconds(21)), () => $"no poll due at 21 s: {_time.Elapsed}");
        Volatile.Write(ref fails, 3);

        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

        Assert.Equal(TimeSpan.FromSeconds(64), _time.Elapsed);
        Assert.Equal(
            "audit_owner_held_elsewhere,audit_owner_stale,audit_owner_taken", Events());
    }

    // Draft 32: failures that go on never fail the writer. It stays not ready and tries again every second, logs once
    // at the 30th failure in a row (29 s), and once more when the record can be read again, here after 60 s; the
    // folder is empty, so it then creates the record and is ready at once.
    [Fact]
    public async Task RecordThatCannotBeReadKeepsTheWriterWaitingAndIsLoggedOnceAfterThirtyFailures()
    {
        var failing = 1;
        await using var writer = new AuditWriter(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Read && Volatile.Read(ref failing) == 1)
            {
                throw new UnauthorizedAccessException("Access to the path is denied.");
            }
        }));
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepAsync(59);
        await TestWriters.WaitForAsync(
            () => _time.HasTimerDueAt(TimeSpan.FromSeconds(60)), () => $"no poll due at 60 s: {_time.Elapsed}");

        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Equal(
            $"cannot read or write the owner record {OwnerPath}: Access to the path is denied.; trying again (AUD-13)",
            writer.State.Reason);
        Assert.False(writer.Started.IsCompleted);
        var logged = Assert.Single(_log.Records);
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Equal("audit_owner_record_failed", logged.EventName);
        Assert.Equal(
            $"cannot read or write the owner record {OwnerPath} (30 failures in a row, the last: Access to the path is "
                + "denied.); still not ready, trying again every 1 s, and watching the record from the start once it "
                + "can be read; logged once until then (AUD-13)",
            logged.Message);

        Volatile.Write(ref failing, 0);
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

        Assert.Equal(TimeSpan.FromSeconds(60), _time.Elapsed);
        Assert.Equal(AuditWriterStatus.Ready, (await writer.Started).Status);
        Assert.Equal("audit_owner_record_failed,audit_owner_record_recovered", Events());
        Assert.Equal(
            $"the owner record {OwnerPath} can be read and written again, after 60 failures in a row; watching it "
                + "from the start (AUD-13)",
            _log.Lines[^1]);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
    }

    // Two starters on an empty folder: only one can create the record. The other finds it there, as another
    // gateway's, and waits for it.
    [Fact]
    public async Task StarterThatLosesTheCreateRaceWaitsForTheWinner()
    {
        var winner = AuditOwnerRecord.Format(_other, 0);
        var raced = 0;
        var writer = new AuditWriter(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Create && Interlocked.Exchange(ref raced, 1) == 0)
            {
                _folder.WriteBytes(AuditFolder.OwnerFileName, winner);
            }
        }));
        try
        {
            writer.Start();
            await TestWriters.WaitForAsync(() => _time.HasTimerDueAt(_second), () => "no poll due at 1 s");
            _time.Advance(_second);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");

            Assert.Equal(winner, ReadRecord());
            Assert.Equal("gravenward.lock,gravenward.owner", Joined(_folder.FileNames()));
            Assert.Equal("audit_owner_held_elsewhere", Assert.Single(_log.Records).EventName);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal(winner, ReadRecord());
    }

    // A record removed during the takeover's wait (the other gateway stopped cleanly after writing over this one's
    // takeover) is gone at the read back: the takeover is lost, and the writer creates the record afresh.
    [Fact]
    public async Task RecordRemovedDuringTheTakeoverWaitIsCreatedAfresh()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 3));
        await using var writer = new AuditWriter(Options());
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepAsync(30);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 0));
        _folder.Delete(AuditFolder.OwnerFileName);

        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

        Assert.Equal(TimeSpan.FromSeconds(40), _time.Elapsed);
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
        Assert.Equal(
            $"another gateway wrote or removed the owner record {OwnerPath} during the takeover (it holds no "
                + "record); still not ready, and watching the record again (AUD-13)",
            _log.Lines[^2]);
        Assert.Equal($"took the owner record {OwnerPath}", _log.Lines[^1]);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // The takeover's record is this writer's from its write: a stop during the wait removes it, so the next start
    // need not wait for it, and nothing else in the folder was touched.
    [Fact]
    public async Task StopDuringTheTakeoverWaitRemovesItsOwnRecord()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 3));
        var writer = new AuditWriter(Options());
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepAsync(30);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 0));

        await writer.DisposeAsync();

        Assert.Equal(AuditWriterStatus.Stopped, (await writer.Started).Status);
        Assert.False(File.Exists(OwnerPath), "the stop left the takeover's record");
        Assert.Equal("gravenward.lock", Joined(_folder.FileNames()));
    }

    // Draft 32: the startup checks a rejoining writer reruns read the log files, their numbers and sizes from disk,
    // never from what it last wrote. Here the other gateway's writer rotated to audit-000002.jsonl and filled it past
    // the rotation size, so this writer's gateway_start starts audit-000003.jsonl, linked to the other writer's last
    // entry.
    [Fact]
    public async Task RejoinAfterTheOtherWriterRotatedContinuesFromItsNewestFile()
    {
        const int rotateBytes = 4096;
        var writer = await TestWriters.StartAsync(Options(rotateBytes: rotateBytes));
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
            AppendAsOtherWriter("other_1");
            WriteAsOtherWriter(
                "audit-000002.jsonl",
                OtherFileRotated("audit-000001.jsonl"),
                new JsonObject { ["type"] = "other_2", ["pad"] = new string('x', rotateBytes) });
            var fileTwo = _folder.ReadBytes("audit-000002.jsonl");
            Assert.True(fileTwo.Length > rotateBytes, $"{fileTwo.Length} bytes");

            await RejoinOnceStaleAsync(writer);

            Assert.True((await AppendAsync(writer, "after")).IsWritten);
            Assert.Equal(fileTwo, _folder.ReadBytes("audit-000002.jsonl"));
        }
        finally
        {
            await writer.DisposeAsync();
        }

        var chain = ReadFolderChain(_folder.Root);
        Assert.Equal(
            "chain_start,gateway_start,before,other_1,file_rotated,other_2,file_rotated,gateway_start,after",
            Types(chain));
        Assert.Equal(
            "audit-000001.jsonl,audit-000002.jsonl,audit-000003.jsonl",
            Joined(LogFiles(_folder.Root).Select(path => Path.GetFileName(path))));
        var third = ReadEntries(_folder.PathOf("audit-000003.jsonl"));
        Assert.Equal("file_rotated,gateway_start,after", Types(third));
        Assert.Equal("audit-000002.jsonl", Text(third[0], "old_file"));
    }

    // The other gateway's writer was killed with part of a line written, or just after it created the next log file at
    // a rotation: the rejoining writer recovers from disk as a start does, moving the partial line aside and recording
    // it (AUD-12), or writing file_rotated into the empty file (section 7.6), before its gateway_start.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RejoinAfterTheOtherWriterWasKilledRecoversWhatItLeftFromDisk(bool midRotation)
    {
        var partial = Encoding.UTF8.GetBytes("{\"type\":\"other_2\",\"v\":1,\"seq\":");
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
            AppendAsOtherWriter("other_1");
            if (midRotation)
            {
                _folder.WriteBytes("audit-000002.jsonl", []);
            }
            else
            {
                _folder.AppendBytes("audit-000001.jsonl", partial);
            }

            await RejoinOnceStaleAsync(writer);

            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        var chain = ReadFolderChain(_folder.Root);
        if (midRotation)
        {
            Assert.Equal("chain_start,gateway_start,before,other_1,file_rotated,gateway_start,after", Types(chain));
            var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
            Assert.Equal("file_rotated,gateway_start,after", Types(second));
            Assert.Equal("audit-000001.jsonl", Text(second[0], "old_file"));
        }
        else
        {
            Assert.Equal("chain_start,gateway_start,before,other_1,chain_recovered,gateway_start,after", Types(chain));
            Assert.Equal("partial_line", Text(chain[4], "reason"));
            Assert.Equal("audit-000001.jsonl.partial", Text(chain[4], "partial_file"));
            Assert.Equal(partial.Length, Number(chain[4], "partial_bytes"));
            Assert.Equal(partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
            Assert.Equal("audit-000001.jsonl", Joined(LogFiles(_folder.Root).Select(path => Path.GetFileName(path))));
        }
    }

    // Section 7.5 (Draft 32): deleted logs are detected by anchors, not by the folder rules, and a writer that stopped
    // writing, or recovers from a fault, reruns the startup checks. Log files that are gone while it runs (moved aside
    // or deleted) therefore start a new chain in the empty folder, or finish the first start whose instance_id is still
    // there, as at a start: the writer is ready again with one valid chain in the folder, never failed for good, and
    // says which chain of its is gone. A fenced writer acts as a starting gateway: it finds no record, creates it at
    // once, reruns the startup checks from disk and writes gateway_start before any other entry.
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task LogFilesGoneWhileTheWriterRunsStartANewChain(bool fenced, bool keepInstanceId)
    {
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            var lostInstanceId = _folder.ReadText("instance_id").TrimEnd('\n');
            _folder.Delete("audit-000001.jsonl");
            if (!keepInstanceId)
            {
                _folder.Delete("instance_id");
            }

            if (fenced)
            {
                // The record went with the files: the heartbeat at 5 s (after the sync at 1 s) finds it gone and stops
                // the writer, which then finds no record and takes the folder again at once, with no clock moved. The
                // heartbeat runs on the thread pool after the clock moves, and until then the writer still shows the
                // ready state it had before, so the test waits for the rejoin itself, not for a ready state: an entry
                // appended before the heartbeat would be answered not ready by the fence.
                _folder.Delete(AuditFolder.OwnerFileName);
                await AdvanceToTimerAsync(_second);
                await AdvanceToTimerAsync(_heartbeat);
                await TestWriters.WaitForAsync(
                    () => _log.Records.Any(record => record.EventName == "audit_owner_rejoined"), () => $"{_log}");
                Assert.Equal(_heartbeat, _time.Elapsed);
                Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
            }
            else
            {
                _stream!.Fault = new IOException("No space left on device");
                Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
            }

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

            Assert.True((await AppendAsync(writer, "after")).IsWritten);
            Assert.Equal(1L, writer.GatewayStartSeq);

            // One valid chain in the folder, as verify reads it: the new chain's own file and nothing of the old one.
            var chain = ReadFolderChain(_folder.Root);
            Assert.Equal("chain_start,gateway_start,after", Types(chain));
            Assert.Equal("audit-000001.jsonl", Joined(LogFiles(_folder.Root).Select(path => Path.GetFileName(path))));
            var instanceId = Text(chain[0], "instance_id");
            Assert.Equal(keepInstanceId, instanceId == lostInstanceId);
            Assert.Equal(instanceId + "\n", _folder.ReadText("instance_id"));
            // How a check finds the loss depends on whether the new chain kept the instance_id (section 7.8). No
            // first start was interrupted, so audit_unfinished_first_start is not logged when it did.
            // An error line on the console (TEL-3), not an entry: the new chain starts with chain_start at seq 0. It
            // gives the last seq this writer had forced to disk: 2, synced at 1 s, or as the faulted log file closed.
            var lost = Assert.Single(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.Equal(LogLevel.Error, lost.Level);
            var detection = keepInstanceId
                ? "the new chain keeps that instance_id, so gravenward verify --anchors on this folder reports an "
                    + "anchor of the chain that is gone as hash_differs or missing_from_chain"
                : "the new chain has a new instance_id, so gravenward verify --anchors on this folder lists the "
                    + "anchors of the chain that is gone as other_instance_not_checked and passes; verify a parent "
                    + "folder that holds this one with --all-instances, which reports that instance_id as log_missing";
            Assert.Equal(
                $"the audit log files in {_folder.Root} no longer hold the chain this gateway had open (instance_id "
                    + $"{lostInstanceId}): they are gone or empty, so a new chain starts there (section 7.5); the last "
                    + "entry of it this gateway had forced to disk is seq 2. Only anchors show the loss (VER-3), and "
                    + "only of entries that were forced to disk and anchored before the files went: "
                    + detection,
                lost.Message);
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_unfinished_first_start");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            if (fenced)
            {
                // Stopped, then the startup checks from disk, then back: nothing failed or waited in between.
                Assert.Equal("audit_owner_lost,audit_chain_lost,audit_owner_rejoined", Events());
            }
        }
        finally
        {
            await writer.DisposeAsync();
        }
    }

    // AUD-5, ANC-1: the new chain that replaces one whose log files are gone gets its own gateway_start, also when the
    // write of its start entries is cut short after chain_start, so that the next reopening continues a chain with no
    // gateway_start. Until it is written GatewayStartSeq names none, so the startup anchor waits for the new chain's
    // gateway_start and not for the seq of the chain that is gone; the new chain is a new generation, also when it
    // keeps the instance_id.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NewChainWhoseStartIsCutShortAfterChainStartStillGetsItsGatewayStart(bool keepInstanceId)
    {
        var opens = 0;
        var writer = await TestWriters.StartAsync(Options(opened: stream =>
        {
            // The second log stream is the new chain's: its first write reaches the file up to chain_start only.
            if (Interlocked.Increment(ref opens) == 2)
            {
                stream.FailAfterLines(1, new IOException("Input/output error"));
            }
        }));
        var lostInstanceId = _folder.ReadText("instance_id").TrimEnd('\n');
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            Assert.Equal(1L, writer.GatewayStartSeq);
            _folder.Delete("audit-000001.jsonl");
            if (!keepInstanceId)
            {
                _folder.Delete("instance_id");
            }

            _stream!.Fault = new IOException("No space left on device");
            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));

            // The retry at 5 s starts the new chain, and its start entries are cut short after chain_start.
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Reason?.Contains("Input/output error", StringComparison.Ordinal) == true,
                () => $"{writer.State}");
            Assert.Equal(2, Volatile.Read(ref opens));
            Assert.Equal("chain_start", Types(ReadChain(_folder.FirstLogPath)));
            Assert.Null(writer.GatewayStartSeq);

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

            Assert.Equal(1L, writer.GatewayStartSeq);
            var synced = writer.LastSynced!;
            Assert.Equal(1L, synced.Seq);
            Assert.Equal(1L, synced.Generation);
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        // One valid chain in the folder, as verify reads it: the new chain's own file, of the instance its instance_id
        // file names, and nothing of the chain that is gone.
        var chain = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start,after", Types(chain));
        Assert.Equal("audit-000001.jsonl", Joined(LogFiles(_folder.Root).Select(path => Path.GetFileName(path))));
        var instanceId = Text(chain[0], "instance_id");
        Assert.Equal(keepInstanceId, instanceId == lostInstanceId);
        Assert.Equal(instanceId + "\n", _folder.ReadText("instance_id"));
    }

    // Section 7.5: the audit folder itself removed, or renamed, while the writer runs. Nothing in it can be tried
    // again, so the retry lets the lock and the record go, takes both again, which creates the folder, and applies the
    // start rules to what is there: a new chain, and ready again without a restart (a single gateway with no other
    // writer is never left not ready for good).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AuditFolderThatIsGoneIsCreatedAgainWithANewChain(bool renamed)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("A folder with open files cannot be moved or removed on Windows.");
        }

        var audit = _folder.PathOf("audit");
        var moved = _folder.PathOf("moved");
        var writer = await TestWriters.StartAsync(Options(folder: audit));
        var lostInstanceId = File.ReadAllText(Path.Combine(audit, "instance_id")).TrimEnd('\n');
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            if (renamed)
            {
                Directory.Move(audit, moved);
            }
            else
            {
                Directory.Delete(audit, recursive: true);
            }

            // The sync at 1 s still reaches the open file; the write check and the heartbeat at 5 s find the folder
            // gone.
            await AdvanceToTimerAsync(_second);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
            Assert.False(Directory.Exists(audit));

            // The retry at 10 s takes the folder again.
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
            await WaitForEventAsync("audit_owner_rejoined");

            Assert.Equal(TimeSpan.FromSeconds(10), _time.Elapsed);
            Assert.StartsWith("audit_faulted,", Events(), StringComparison.Ordinal);
            Assert.EndsWith(
                ",audit_folder_gone,audit_chain_lost,audit_ready_again,audit_owner_rejoined",
                Events(),
                StringComparison.Ordinal);
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            Assert.Equal(
                $"the audit folder {audit} is gone or was replaced (removed or renamed while the gateway ran, and "
                    + "perhaps created again): not ready until this gateway has taken the lock and the owner record "
                    + "again, which creates the folder if it is not there, and then it reads the chain from what is "
                    + "there; logged once until the chain is open again (AUD-13, section 7.5)",
                Assert.Single(_log.Records, record => record.EventName == "audit_folder_gone").Message);
            Assert.Equal(
                AuditOwnerRecord.Format(_boot, 1),
                AuditOwnerRecord.Read(Path.Combine(audit, AuditFolder.OwnerFileName)));
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        var chain = ReadFolderChain(audit);
        Assert.Equal("chain_start,gateway_start,after", Types(chain));
        Assert.NotEqual(lostInstanceId, Text(chain[0], "instance_id"));
        Assert.False(File.Exists(Path.Combine(audit, AuditFolder.OwnerFileName)), "the clean stop left the record");
        if (renamed)
        {
            Assert.Equal("chain_start,gateway_start,before", Types(ReadFolderChain(moved)));
        }
    }

    // Section 7.5, QA 2: the audit folder renamed and a new one made in its place while the writer runs (mv audit
    // audit.old && mkdir audit). The writer holds its lock on the file in the folder that went, so the write check at
    // 5 s finds no lock file at the lock's path, and the heartbeat after it no record: the writer acts as a starting
    // gateway, which lets the lock go and takes it again in the new folder before it starts a new chain there. A second
    // writer on the folder then waits for the lock, rather than taking it while the first one writes there.
    [Fact]
    public async Task AuditFolderReplacedWhileTheWriterRunsIsLockedAgainBeforeItsNewChain()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("A folder with open files cannot be moved on Windows.");
        }

        var audit = _folder.PathOf("audit");
        var moved = _folder.PathOf("audit.old");
        var writer = await TestWriters.StartAsync(Options(folder: audit));
        AuditWriter? second = null;
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            Directory.Move(audit, moved);
            Directory.CreateDirectory(audit);

            // The sync at 1 s still reaches the open file in the folder that went.
            await AdvanceToTimerAsync(_second);
            await AdvanceToTimerAsync(_heartbeat);
            await WaitForEventAsync("audit_owner_rejoined");

            Assert.Equal(_heartbeat, _time.Elapsed);
            Assert.True(writer.State.IsReady, $"{writer.State}");
            Assert.True(File.Exists(Path.Combine(audit, AuditFolder.LockFileName)), "no lock file in the new folder");
            var faulted = Assert.Single(_log.Records, record => record.EventName == "audit_faulted");
            Assert.StartsWith(
                $"not ready: the lock file {Path.Combine(audit, AuditFolder.LockFileName)} is gone: the audit folder "
                    + "was replaced (renamed or removed, and created again) while the gateway ran; taking the lock and "
                    + "the owner record again (AUD-13, section 7.5); trying again every ",
                faulted.Message,
                StringComparison.Ordinal);
            Assert.Single(_log.Records, record => record.EventName == "audit_folder_gone");
            Assert.Single(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");

            var waiting = new AuditWriter(TestWriters.Options(audit));
            second = waiting;
            waiting.Start();
            await TestWriters.WaitForAsync(
                () => waiting.State.Status == AuditWriterStatus.WaitingForLock, () => $"{waiting.State}");
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
            Assert.Equal(AuditWriterStatus.WaitingForLock, waiting.State.Status);
        }
        finally
        {
            if (second is not null)
            {
                await second.DisposeAsync();
            }

            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,after", Types(ReadFolderChain(audit)));
        Assert.Equal("chain_start,gateway_start,before", Types(ReadFolderChain(moved)));
    }

    // Section 7.5, QA 2: the audit folder renamed and a copy of it put in its place, the lock file and the owner record
    // included, so that the heartbeat still finds this writer's record. The write check compares the lock file at the
    // lock's path with the one the writer holds the lock on, by device and inode, and finds another file: the writer
    // takes the folder again (the lock, and the record once it has not changed for the stale time, as its own bytes
    // from before may lie over another gateway's), and writes on in the copy, never again through the open file in the
    // folder that went.
    [Fact]
    public async Task AuditFolderReplacedByACopyIsTakenAgainAndWrittenThere()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "The lock file's device and inode are compared on Linux only.");
        var audit = _folder.PathOf("audit");
        var moved = _folder.PathOf("audit.old");
        var writer = await TestWriters.StartAsync(Options(folder: audit));
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            await AdvanceToTimerAsync(_second);
            Directory.Move(audit, moved);
            Directory.CreateDirectory(audit);
            // The lock file is held, and a copy would need a lock of its own to read it: an empty file stands in for it.
            foreach (var path in Directory.GetFiles(moved))
            {
                var copy = Path.Combine(audit, Path.GetFileName(path));
                if (Path.GetFileName(path) == AuditFolder.LockFileName)
                {
                    File.WriteAllBytes(copy, []);
                }
                else
                {
                    File.Copy(path, copy);
                }
            }

            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
            Assert.Equal(
                $"the lock file {Path.Combine(audit, AuditFolder.LockFileName)} is not the file this gateway holds the "
                    + "lock on: the audit folder was replaced (renamed or removed, and created again) while the "
                    + "gateway ran; taking the lock and the owner record again (AUD-13, section 7.5)",
                writer.State.Reason);

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));
            await WaitForEventAsync("audit_owner_rejoined");
            Assert.Single(_log.Records, record => record.EventName == "audit_folder_gone");
            Assert.Contains(_log.Records, record => record.EventName == "audit_owner_own_record_from_before");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,before,gateway_start,after", Types(ReadFolderChain(audit)));
        Assert.Equal("chain_start,gateway_start,before", Types(ReadFolderChain(moved)));
    }

    // Section 7.5, QA 2: the audit folder removed while the writer waits for another gateway's record, at a start or
    // after it stopped writing (rejoining). The next read of the record finds the folder gone: the writer lets the lock
    // go and takes it again after a poll, which creates the folder, then creates its record in the empty folder and
    // starts a new chain there. Never left not ready.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AuditFolderGoneWhileTheWriterWaitsForTheRecordIsCreatedAgain(bool rejoining)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("A folder with open files cannot be removed on Windows.");
        }

        var audit = _folder.PathOf("audit");
        var ownerPath = Path.Combine(audit, AuditFolder.OwnerFileName);
        AuditWriter writer;
        if (rejoining)
        {
            writer = await TestWriters.StartAsync(Options(folder: audit));
        }
        else
        {
            Directory.CreateDirectory(audit);
            File.WriteAllBytes(ownerPath, AuditOwnerRecord.Format(_other, 7));
            writer = new AuditWriter(Options(folder: audit));
            writer.Start();
        }

        try
        {
            // Rejoining: another gateway's record, which the heartbeat at 5 s finds.
            if (rejoining)
            {
                AuditOwnerRecord.Write(ownerPath, AuditOwnerRecord.Format(_other, 7));
                await AdvanceToTimerAsync(_heartbeat);
            }

            // Waiting for the other gateway's record, until its next read a poll from now.
            var poll = _time.Elapsed + _second;
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.WaitingForOwner && _time.HasTimerDueAt(poll),
                () => $"{writer.State} at {_time.Elapsed}");
            Directory.Delete(audit, recursive: true);

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
            await WaitForEventAsync(rejoining ? "audit_owner_rejoined" : "audit_folder_gone");

            Assert.Equal(poll + _second, _time.Elapsed);
            Assert.Single(_log.Records, record => record.EventName == "audit_folder_gone");
            Assert.Equal(rejoining, _log.Records.Any(record => record.EventName == "audit_chain_lost"));
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            Assert.Equal(AuditOwnerRecord.Format(_boot, 1), AuditOwnerRecord.Read(ownerPath));
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,after", Types(ReadFolderChain(audit)));
    }

    // Section 7.5: audit_folder_gone is logged once a streak, at the first time the folder is found gone, however often
    // it is found gone again before the chain is open, and once more in a later streak. A folder that cannot be found
    // is played by the hook before each step on the record.
    [Fact]
    public async Task AuditFolderGoneIsLoggedOnceAStreak()
    {
        var gone = 3;
        var writer = new AuditWriter(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Read && Interlocked.Decrement(ref gone) >= 0)
            {
                throw new DirectoryNotFoundException("Could not find a part of the path.");
            }
        }));
        try
        {
            writer.Start();
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
            Assert.Equal(TimeSpan.FromSeconds(3), _time.Elapsed);
            Assert.Single(_log.Records, record => record.EventName == "audit_folder_gone");

            // A later streak: the heartbeat at 8 s finds the folder gone, the retry at 13 s takes it again, and finds
            // it gone once more while it waits for the record. The record is gone, so it is created at once after.
            _folder.Delete(AuditFolder.OwnerFileName);
            Volatile.Write(ref gone, 2);
            await AdvanceToTimerAsync(TimeSpan.FromSeconds(8));
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
            await WaitForEventAsync("audit_owner_rejoined");

            Assert.Equal(TimeSpan.FromSeconds(14), _time.Elapsed);
            Assert.Equal(2, _log.Records.Count(record => record.EventName == "audit_folder_gone"));
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,gateway_start,after", Types(ReadFolderChain(_folder.Root)));
    }

    // Section 7.5, QA 2: an opening that faults before it has opened and checked the log file changes nothing of what
    // the writer knows of its chain. Here the folder inspection reads the log file as empty (as an SMB client can
    // answer from a size it has cached), which with instance_id looks like an unfinished first start, but the file
    // opened holds the chain after all: the writer faults without starting a new chain there, and at the retry
    // continues the chain it wrote, with no audit_chain_lost, no new generation and no gateway_start, and records the
    // fsync that failed before with the last entry it had synced, as the chain is the same.
    [Fact]
    public async Task OpeningThatFindsTheLogFileHoldsEntriesAfterAllLeavesTheChainAsItWas()
    {
        var opens = 0;
        byte[]? held = null;
        var writer = await TestWriters.StartAsync(Options(opened: stream =>
        {
            // The second log stream is the retry's: the file holds the chain again once it is open.
            if (Interlocked.Increment(ref opens) == 2 && held is { } bytes)
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush();
            }
        }));
        try
        {
            Assert.True((await AppendAsync(writer, "unsynced")).IsWritten);
            var first = _stream!;
            first.SyncFault = new IOException("Input/output error");
            await AdvanceToTimerAsync(_second);
            await TestWriters.WaitForAsync(() => first.IsDisposed, () => $"{writer.State}");
            Assert.Equal(1L, writer.LastSynced!.Seq);
            held = _folder.ReadBytes("audit-000001.jsonl");
            _folder.WriteBytes("audit-000001.jsonl", []);

            // The heartbeat at 5 s, then the retry at 6 s.
            await AdvanceToTimerAsync(_heartbeat);
            await AdvanceToTimerAsync(TimeSpan.FromSeconds(6));
            await TestWriters.WaitForAsync(
                () => writer.State.Reason?.Contains("bytes now", StringComparison.Ordinal) == true,
                () => $"{writer.State}");
            Assert.Equal(1L, writer.GatewayStartSeq);
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");

            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
            Assert.Equal(3, Volatile.Read(ref opens));
            Assert.Equal(1L, writer.GatewayStartSeq);
            var synced = writer.LastSynced!;
            Assert.Equal(3L, synced.Seq);
            Assert.Equal(0L, synced.Generation);
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        var chain = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start,unsynced,chain_recovered,after", Types(chain));
        Assert.Equal("fsync_failed", Text(chain[3], "reason"));
        Assert.Equal(1L, Number(chain[3], "last_synced_seq"));
        Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");
        Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_unfinished_first_start");
        Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
    }

    // Section 7.5, taking the folder again (Draft 34): this writer stopped writing; another gateway found the folder
    // empty and started a chain of its own there, with another instance_id; once its record is stale, this writer takes
    // the folder over. That chain is not the one this writer had open, so, as the Restart rule keeps a start not ready
    // when the last line has another instance_id, it stays not ready and logs why (audit_chain_refused): no new
    // generation, no gateway_start, nothing written and the files left as they are, read again at each retry. Once an
    // operator moves the folder's contents aside, the folder is empty and the writer starts a new chain there, with the
    // error line audit_chain_lost for the chain it had open (the last seq it had forced to disk: 1, as the fsync of
    // seq 2 failed), and carries no fsync_failed record owed to that chain into the new one.
    [Fact]
    public async Task RejoinIntoAChainThatAnotherGatewayStartedStaysNotReadyUntilTheFolderIsMovedAside()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("A held lock file cannot be moved on Windows.");
        }

        using var aside = new TestAuditFolder();
        var openings = 0;
        var writer = await TestWriters.StartAsync(Options(checkWritable: _ => Interlocked.Increment(ref openings)));
        var lostInstanceId = _folder.ReadText("instance_id").TrimEnd('\n');
        const string otherInstanceId = "5c4d3e2f-1a0b-4c9d-8e7f-6a5b4c3d2e1f";
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            var first = _stream!;
            first.SyncFault = new IOException("Input/output error");
            await AdvanceToTimerAsync(_second);
            await TestWriters.WaitForAsync(() => first.IsDisposed, () => $"{writer.State}");
            Assert.Equal(1L, writer.LastSynced!.Seq);

            // The other gateway: the folder emptied, its own chain started there, and its record.
            _folder.Delete("audit-000001.jsonl");
            _folder.WriteText("instance_id", otherInstanceId + "\n");
            WriteNewChainAsOtherWriter(otherInstanceId, "chain_start", "gateway_start");
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 3));
            var instanceIdBytes = _folder.ReadBytes("instance_id");
            var logBytes = _folder.ReadBytes("audit-000001.jsonl");

            // The heartbeat at 5 s finds the other record; it is stale 30 s later, and read back 10 s after that, when
            // the opening refuses the chain.
            var reason = $"the last entry of {_folder.FirstLogPath} has instance_id {otherInstanceId}, not "
                + $"{lostInstanceId}, the chain this gateway had open: another gateway started a chain there, or "
                + "another folder was put in the place of this one. The folder is left as it is; to start a new chain "
                + "there on purpose, move the folder's contents aside (section 7.5)";
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
            await StepUntilAsync(writer, () => writer.State.Reason == reason, TimeSpan.FromMinutes(2));
            await WaitForEventAsync("audit_chain_refused");

            await StaysRefusedAsync(writer, () => Volatile.Read(ref openings), reason);
            Assert.Equal(instanceIdBytes, _folder.ReadBytes("instance_id"));
            Assert.Equal(logBytes, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Equal(
                "audit-000001.jsonl,gravenward.lock,gravenward.owner,instance_id", Joined(_folder.FileNames()));
            var synced = writer.LastSynced!;
            Assert.Equal(1L, synced.Seq);
            Assert.Equal(0L, synced.Generation);
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_owner_rejoined");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            var refused = Assert.Single(_log.Records, record => record.EventName == "audit_chain_refused");
            Assert.Equal(LogLevel.Error, refused.Level);
            Assert.Equal($"not ready: {reason}; trying again every 5 s", refused.Message);

            // The operator moves the folder's contents aside (mv audit/* aside/), the record and the lock file with
            // them: the writer takes the folder again and starts a new chain in the empty folder.
            MoveContentsAside(aside.Root);
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(3));
            await WaitForEventAsync("audit_owner_rejoined");

            var lost = Assert.Single(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.Equal(LogLevel.Error, lost.Level);
            Assert.StartsWith(
                $"the audit log files in {_folder.Root} no longer hold the chain this gateway had open (instance_id "
                    + $"{lostInstanceId}): they are gone or empty, so a new chain starts there (section 7.5); the last "
                    + "entry of it this gateway had forced to disk is seq 1. Only anchors show the loss (VER-3), and "
                    + "only of entries that were forced to disk and anchored before the files went: the new chain has "
                    + "a new instance_id, so ",
                lost.Message,
                StringComparison.Ordinal);
            Assert.True(EventIndex("audit_chain_refused") < EventIndex("audit_chain_lost"), Events());
            Assert.Equal(1L, writer.GatewayStartSeq);
            synced = writer.LastSynced!;
            Assert.Equal(1L, synced.Seq);
            Assert.Equal(1L, synced.Generation);
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        // One valid chain in the folder, of a new instance_id, with no record of the chain that is gone; the other
        // gateway's files moved aside as they were.
        var chain = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start,after", Types(chain));
        var instanceId = Text(chain[0], "instance_id");
        Assert.NotEqual(lostInstanceId, instanceId);
        Assert.NotEqual(otherInstanceId, instanceId);
        Assert.Equal(instanceId + "\n", _folder.ReadText("instance_id"));
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(aside.Root)));
        Assert.Equal(otherInstanceId + "\n", aside.ReadText("instance_id"));
    }

    // Section 7.5, taking the folder again (Draft 34), the one addition to the start rules: the chain on disk cut back
    // to before entries this writer had forced to disk, under the same instance_id (put back from an older copy, say).
    // A reopening, at the retry after a fault or on a rejoin (here after its record went), stays not ready and logs
    // why: no new generation, no gateway_start, nothing written and the files left as they are, read again at each
    // retry. Once an operator moves the folder's contents aside, the writer starts a new chain in the empty folder,
    // with the error line audit_chain_lost giving the last seq it had forced to disk (3).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChainCutBackBeforeASyncedEntryStaysNotReadyUntilTheFolderIsMovedAside(bool rejoining)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("A held lock file cannot be moved on Windows.");
        }

        using var aside = new TestAuditFolder();
        var openings = 0;
        var writer = await TestWriters.StartAsync(Options(checkWritable: _ => Interlocked.Increment(ref openings)));
        var instanceId = _folder.ReadText("instance_id").TrimEnd('\n');
        try
        {
            Assert.True((await AppendAsync(writer, "a")).IsWritten);
            Assert.True((await AppendAsync(writer, "b")).IsWritten);
            await AdvanceToTimerAsync(_second);
            await TestWriters.WaitForAsync(() => writer.LastSynced?.Seq == 3, () => $"{writer.LastSynced}");

            // The first two lines only: chain_start and gateway_start.
            var bytes = _folder.ReadBytes("audit-000001.jsonl");
            var secondLineEnd = Array.IndexOf(bytes, (byte)'\n', Array.IndexOf(bytes, (byte)'\n') + 1);
            var cut = bytes[..(secondLineEnd + 1)];
            if (rejoining)
            {
                // The heartbeat at 5 s finds no record, and the writer takes the folder again at once.
                _folder.Delete("audit-000001.jsonl");
                _folder.WriteBytes("audit-000001.jsonl", cut);
                _folder.Delete(AuditFolder.OwnerFileName);
                await AdvanceToTimerAsync(_heartbeat);
            }
            else
            {
                var first = _stream!;
                first.Fault = new IOException("No space left on device");
                Assert.Equal(
                    AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
                await TestWriters.WaitForAsync(() => first.IsDisposed, () => $"{writer.State}");
                _folder.WriteBytes("audit-000001.jsonl", cut);
            }

            var reason = $"the chain in {_folder.FirstLogPath} (instance_id {instanceId}) ends at seq 1, before seq "
                + "3, the last entry this gateway had forced to disk: the log files were cut back, or put back from "
                + "an older copy. The folder is left as it is; to start a new chain there on purpose, move the "
                + "folder's contents aside (section 7.5)";
            await StepUntilAsync(writer, () => writer.State.Reason == reason, TimeSpan.FromMinutes(1));
            await WaitForEventAsync("audit_chain_refused");

            await StaysRefusedAsync(writer, () => Volatile.Read(ref openings), reason);
            Assert.Equal(cut, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Equal(instanceId + "\n", _folder.ReadText("instance_id"));
            Assert.Equal(
                "audit-000001.jsonl,gravenward.lock,gravenward.owner,instance_id", Joined(_folder.FileNames()));
            Assert.Equal(1L, writer.GatewayStartSeq);
            var synced = writer.LastSynced!;
            Assert.Equal(3L, synced.Seq);
            Assert.Equal(0L, synced.Generation);
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "refused"));
            Assert.Equal(cut, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
            var refused = Assert.Single(_log.Records, record => record.EventName == "audit_chain_refused");
            Assert.Equal(LogLevel.Error, refused.Level);

            MoveContentsAside(aside.Root);
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));
            await WaitForEventAsync("audit_owner_rejoined");

            var lost = Assert.Single(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.Equal(LogLevel.Error, lost.Level);
            Assert.StartsWith(
                $"the audit log files in {_folder.Root} no longer hold the chain this gateway had open (instance_id "
                    + $"{instanceId}): they are gone or empty, so a new chain starts there (section 7.5); the last "
                    + "entry of it this gateway had forced to disk is seq 3. ",
                lost.Message,
                StringComparison.Ordinal);
            Assert.True(EventIndex("audit_chain_refused") < EventIndex("audit_chain_lost"), Events());
            Assert.Equal(1L, writer.GatewayStartSeq);
            Assert.Equal(1L, writer.LastSynced!.Generation);
            Assert.True((await AppendAsync(writer, "after")).IsWritten);
        }
        finally
        {
            await writer.DisposeAsync();
        }

        var chain = ReadFolderChain(_folder.Root);
        Assert.Equal("chain_start,gateway_start,after", Types(chain));
        Assert.NotEqual(instanceId, Text(chain[0], "instance_id"));
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(aside.Root)));
        Assert.Equal(instanceId + "\n", aside.ReadText("instance_id"));
    }

    // Section 7.5 with section 7.6's empty highest file: the chain on disk, with another instance_id, ends in an empty
    // audit-000002.jsonl, a rotation cut short, so its last entry is read from audit-000001.jsonl. The refusal names
    // that file, the one the last entry came from, not the empty one, and changes neither (no file_rotated).
    [Fact]
    public async Task RefusalAfterARotationCutShortNamesTheFileOfTheLastEntry()
    {
        var openings = 0;
        var writer = await TestWriters.StartAsync(Options(checkWritable: _ => Interlocked.Increment(ref openings)));
        var lostInstanceId = _folder.ReadText("instance_id").TrimEnd('\n');
        const string otherInstanceId = "7e6d5c4b-3a29-4180-9f8e-7d6c5b4a3928";
        try
        {
            Assert.True((await AppendAsync(writer, "before")).IsWritten);
            var first = _stream!;
            first.Fault = new IOException("No space left on device");
            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
            await TestWriters.WaitForAsync(() => first.IsDisposed, () => $"{writer.State}");

            // Another chain put in its place, whose rotation into audit-000002.jsonl was cut short.
            _folder.Delete("audit-000001.jsonl");
            _folder.WriteText("instance_id", otherInstanceId + "\n");
            WriteNewChainAsOtherWriter(otherInstanceId, "chain_start", "gateway_start");
            _folder.WriteText("audit-000002.jsonl", string.Empty);
            var logBytes = _folder.ReadBytes("audit-000001.jsonl");

            var reason = $"the last entry of {_folder.FirstLogPath} has instance_id {otherInstanceId}, not "
                + $"{lostInstanceId}, the chain this gateway had open: another gateway started a chain there, or "
                + "another folder was put in the place of this one. The folder is left as it is; to start a new chain "
                + "there on purpose, move the folder's contents aside (section 7.5)";
            await StepUntilAsync(writer, () => writer.State.Reason == reason, TimeSpan.FromMinutes(1));
            await WaitForEventAsync("audit_chain_refused");

            await StaysRefusedAsync(writer, () => Volatile.Read(ref openings), reason);
            Assert.Equal(logBytes, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Empty(_folder.ReadBytes("audit-000002.jsonl"));
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_chain_lost");
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
        }
        finally
        {
            await writer.DisposeAsync();
        }
    }

    // Section 7.5, QA 2, the fence count: an append that read the writer's state as ready in its chain queues its entry
    // only after the writer has found that chain's log files gone and opened a new chain. It carries the count from
    // before the new chain, so the writer answers it NotReady and never writes it in the new chain.
    [Fact]
    public async Task AppendThatSawTheWriterReadyBeforeANewChainIsNeverWrittenInIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var hold = 0;
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var writer = await TestWriters.StartAsync(Options(afterAppendSawReady: async () =>
        {
            if (Interlocked.Exchange(ref hold, 0) == 1)
            {
                reached.SetResult();
                await release.Task;
            }
        }));
        Volatile.Write(ref hold, 1);
        var held = AppendAsync(writer, "held");
        await reached.Task.WaitAsync(TestWriters.Timeout, cancellationToken);

        _folder.Delete("audit-000001.jsonl");
        _stream!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));
        Assert.Equal(1L, writer.LastSynced!.Generation);
        Assert.False(held.IsCompleted);
        release.SetResult();

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), await held);
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        Assert.Equal("chain_start,gateway_start,after", Types(ReadFolderChain(_folder.Root)));
    }

    // QA 3, Draft 33: after a slow heartbeat the writer takes its record again; if another gateway wrote to the chain
    // meanwhile (it took the folder over unseen, and stopped writing when its own heartbeat found this gateway's
    // record), the last line on disk is not this writer's last one, so the chain shows where this one went on:
    // gateway_start before anything more. With no other writer it adds nothing
    // (SlowHeartbeatFaultsTheWriterUntilItHasTakenTheRecordAgain).
    [Fact]
    public async Task RetakeAfterAnotherGatewayWroteWritesGatewayStartFirst()
    {
        var slow = 0;
        await using var writer = await TestWriters.StartAsync(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Write && Interlocked.Exchange(ref slow, 0) == 1)
            {
                _time.Advance(_heartbeat);
            }
        }));
        Assert.True((await AppendAsync(writer, "before")).IsWritten);
        Volatile.Write(ref slow, 1);
        await AdvanceToTimerAsync(_second);
        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        AppendAsOtherWriter("other_1");

        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(1));

        Assert.Equal(TimeSpan.FromSeconds(25), _time.Elapsed);
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        Assert.Equal(4L, writer.GatewayStartSeq);
        Assert.Equal(
            "chain_start,gateway_start,before,other_1,gateway_start,after", Types(ReadChain(_folder.FirstLogPath)));
        var found = Assert.Single(_log.Records, record => record.EventName == "audit_written_while_unsure");
        Assert.Equal(
            $"the last line on disk in {_folder.Root} (seq 3) is not the last one this gateway knows it wrote (seq 2): "
                + "another gateway may have written while this one's owner record was in doubt; writing gateway_start "
                + "before anything more (AUD-13)",
            found.Message);
    }

    // A rejoining writer counts a record with its own boot ID as its own only once its takeover has written it: bytes
    // of its own from before it stopped writing (here a heartbeat whose write reached the share late, over the other
    // gateway's takeover) are watched as another gateway's record is, and are said to be its own from before.
    [Fact]
    public async Task RejoiningWriterWatchesItsOwnRecordFromBeforeItStoppedWriting()
    {
        var writer = await TestWriters.StartAsync(Options());
        var late = AuditOwnerRecord.Format(_boot, 2);
        try
        {
            AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => _time.HasTimerDueAt(TimeSpan.FromSeconds(6)), () => $"{writer.State}; {_log}");
            AuditOwnerRecord.Write(OwnerPath, late);
            await StepAndSettleAsync(1);

            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.Equal(
                $"the owner record {OwnerPath} holds this gateway's own record from before it stopped writing, which "
                    + "may lie over another gateway's takeover (AUD-13)",
                writer.State.Reason);
            Assert.Equal(late, ReadRecord());
            Assert.Equal("audit_owner_lost,audit_owner_held_elsewhere,audit_owner_own_record_from_before", Events());
            Assert.Equal(
                $"the owner record {OwnerPath} holds this gateway's own record from before it stopped writing (boot ID "
                    + $"{_boot}), which may lie over another gateway's takeover; not ready until it has not changed "
                    + "for 30 s (AUD-13)",
                _log.Lines[^1]);

            // Unchanged since 6 s: stale at 36 s, written then, read back at 46 s, as any other record.
            await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

            Assert.Equal(TimeSpan.FromSeconds(46), _time.Elapsed);
            Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // QA 3: each step on the record counts its own failures in a row, so a takeover's write that keeps failing is
    // logged at its 30th failure although the reads between its tries work, and once when it works again. Here the
    // stale time is 4 s and the heartbeat 1 s, so the write is tried every 5 s.
    [Fact]
    public async Task TakeoverWriteThatKeepsFailingIsLoggedOnceAfterThirtyFailures()
    {
        var failing = 1;
        _folder.WriteBytes(AuditFolder.OwnerFileName, AuditOwnerRecord.Format(_other, 0));
        await using var writer = new AuditWriter(Options(
            heartbeat: _second,
            stale: TimeSpan.FromSeconds(4),
            beforeOwnerRecord: operation =>
            {
                if (operation == AuditOwnerOperation.Write && Volatile.Read(ref failing) == 1)
                {
                    throw new IOException("Input/output error");
                }
            }));
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        while (!_log.Records.Any(record => record.EventName == "audit_owner_record_failed"))
        {
            Assert.True(_time.Elapsed < TimeSpan.FromMinutes(5), $"not logged by {_time.Elapsed}: {writer.State}");
            await StepAndSettleAsync(1);
        }

        Assert.Equal(TimeSpan.FromSeconds(149), _time.Elapsed);
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Equal(
            $"cannot read or write the owner record {OwnerPath}: Input/output error; trying again (AUD-13)",
            writer.State.Reason);
        Assert.Equal(30, _log.Records.Count(record => record.EventName == "audit_owner_stale"));
        Assert.Equal(
            $"cannot read or write the owner record {OwnerPath} (30 failures in a row, the last: Input/output error); "
                + "still not ready, trying again every 1 s, and watching the record from the start once it can be "
                + "read; logged once until then (AUD-13)",
            Assert.Single(_log.Records, record => record.EventName == "audit_owner_record_failed").Message);

        Volatile.Write(ref failing, 0);
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(5));

        Assert.Equal(TimeSpan.FromSeconds(156), _time.Elapsed);
        Assert.Equal(
            $"the owner record {OwnerPath} can be read and written again, after 30 failures in a row; watching it "
                + "from the start (AUD-13)",
            Assert.Single(_log.Records, record => record.EventName == "audit_owner_record_recovered").Message);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // QA 3, the fence count: an append that read the writer's state as ready just before the writer stopped writing
    // queues its entry only after the writer has taken the record again and is ready once more. It carries the count
    // from before the fence, so the writer answers it NotReady and never writes it.
    [Fact]
    public async Task AppendThatSawTheWriterReadyBeforeItStoppedWritingIsNeverWritten()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var hold = 0;
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var writer = await TestWriters.StartAsync(Options(afterAppendSawReady: async () =>
        {
            if (Interlocked.Exchange(ref hold, 0) == 1)
            {
                reached.SetResult();
                await release.Task;
            }
        }));
        Volatile.Write(ref hold, 1);
        var held = AppendAsync(writer, "held");
        await reached.Task.WaitAsync(TestWriters.Timeout, cancellationToken);

        // The record is gone at the next heartbeat: the writer stops writing, then creates the record again at once.
        _folder.Delete(AuditFolder.OwnerFileName);
        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(
            () => _log.Records.Any(record => record.EventName == "audit_owner_rejoined") && writer.State.IsReady,
            () => $"{writer.State}; {_log}");
        Assert.False(held.IsCompleted);
        release.SetResult();

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), await held);
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        Assert.Equal("chain_start,gateway_start,gateway_start,after", Types(ReadChain(_folder.FirstLogPath)));
    }

    // OPS-3: the last entry asked for while the writer takes the record again, after RejoinAsync last looked (here
    // during the heartbeat that follows the record's create): the writer opens nothing and writes no gateway_start, and
    // the stop removes the record it created.
    [Fact]
    public async Task LastEntryAskedForWhileTheWriterTakesTheRecordAgainStopsItBeforeGatewayStart()
    {
        var armed = 0;
        AuditWriter? hooked = null;
        Task<AuditAppendResult>? last = null;
        var writer = await TestWriters.StartAsync(Options(beforeOwnerRecord: operation =>
        {
            if (operation == AuditOwnerOperation.Write && Interlocked.Exchange(ref armed, 0) == 1)
            {
                last = hooked!.AppendLastAsync(
                    new JsonObject { ["type"] = "gateway_stop" }, TestContext.Current.CancellationToken).AsTask();
            }
        }));
        hooked = writer;
        try
        {
            _folder.Delete(AuditFolder.OwnerFileName);
            Volatile.Write(ref armed, 1);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(() => last is not null && File.Exists(OwnerPath), () => $"{writer.State}");

            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), await last!);
            await TestWriters.WaitForAsync(
                () => _time.PendingTimerCount == 0, () => $"the writer still waits on a timer: {writer.State}");
            Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
            Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_owner_rejoined");
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.False(File.Exists(OwnerPath), "the stop left the record the writer created");
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // The stale time must leave room for the takeover's two intervals and a heartbeat.
    [Fact]
    public void StaleTimeOfThreeIntervalsOrLessIsRefused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditWriter(TestWriters.Options(
            _folder.Root, ownerHeartbeatInterval: _heartbeat, ownerStaleAfter: 3 * _heartbeat)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditWriter(TestWriters.Options(
            _folder.Root, ownerHeartbeatInterval: TimeSpan.Zero, ownerStaleAfter: _stale)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditWriter(TestWriters.Options(
            _folder.Root, ownerPollInterval: TimeSpan.Zero)));
    }

    // The writer's own intervals (section 7.5), the fake clock (or one that moves it), a log stream the test can fail
    // (and arm as each is opened), and the test's hook before each step on the owner record; the audit folder is the
    // test folder unless one is given.
    private AuditWriterOptions Options(
        TimeSpan? retryInterval = null,
        Action<AuditOwnerOperation>? beforeOwnerRecord = null,
        TimeProvider? time = null,
        long? rotateBytes = null,
        Func<Task>? afterAppendSawReady = null,
        TimeSpan? heartbeat = null,
        TimeSpan? stale = null,
        string? folder = null,
        Action<ControlledStream>? opened = null,
        Action<string>? checkWritable = null) => TestWriters.Options(
        folder ?? _folder.Root,
        time ?? _time,
        _log,
        openLog: path =>
        {
            var stream = new ControlledStream(path);
            opened?.Invoke(stream);
            return _stream = stream;
        },
        rotateBytes: rotateBytes,
        retryInterval: retryInterval,
        ownerHeartbeatInterval: heartbeat ?? _heartbeat,
        ownerStaleAfter: stale ?? _stale,
        ownerPollInterval: _second,
        bootId: _boot,
        checkWritable: checkWritable,
        beforeOwnerRecord: beforeOwnerRecord,
        afterAppendSawReady: afterAppendSawReady);

    private static Task<AuditAppendResult> AppendAsync(AuditWriter writer, string type) =>
        writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken).AsTask();

    // The operating log's event names, comma-separated.
    private string Events() => string.Join(",", _log.Records.Select(record => record.EventName));

    // Where the operating log first holds the event, or -1.
    private int EventIndex(string eventName) =>
        _log.Records.Select(record => record.EventName).ToList().IndexOf(eventName);

    // Section 7.5: an operator moves the audit folder's contents aside to start a new chain on purpose (mv audit/*
    // aside/): every file in it, the owner record and the lock file included.
    private void MoveContentsAside(string aside)
    {
        foreach (var name in _folder.FileNames())
        {
            File.Move(_folder.PathOf(name), Path.Combine(aside, name));
        }
    }

    // Plays the writer of the gateway that took the folder over: appends entries of these types to the first log file,
    // each chained to the last complete line on disk, as that writer does.
    private void AppendAsOtherWriter(params string[] types) =>
        WriteAsOtherWriter("audit-000001.jsonl", [.. types.Select(type => new JsonObject { ["type"] = type })]);

    // Plays a gateway that found the folder empty and started a chain of its own there, with this instance_id: entries
    // of these types in the first log file, from chain_start at seq 0.
    private void WriteNewChainAsOtherWriter(string instanceId, params string[] types)
    {
        var seq = -1L;
        var prevHash = EntryHash.ZeroHash;
        foreach (var type in types)
        {
            seq++;
            var entry = new JsonObject
            {
                ["type"] = type,
                ["v"] = 1,
                ["seq"] = seq,
                ["ts"] = "2026-12-20T12:00:03.000Z",
                ["instance_id"] = instanceId,
                ["prev_hash"] = prevHash,
            };
            var line = EntryHash.WriteLine(entry, out prevHash);
            _folder.AppendBytes("audit-000001.jsonl", [.. line, (byte)'\n']);
        }
    }

    // The same, with whole entries (type and fields), to the named log file, which is created if it is not there.
    private void WriteAsOtherWriter(string file, params JsonObject[] entries)
    {
        var last = ReadFolderChain(_folder.Root, out _)[^1];
        var seq = Number(last, "seq");
        var prevHash = Text(last, "hash");
        foreach (var entry in entries)
        {
            seq++;
            entry["v"] = 1;
            entry["seq"] = seq;
            entry["ts"] = "2026-12-20T12:00:03.000Z";
            entry["instance_id"] = Text(last, "instance_id");
            entry["prev_hash"] = prevHash;
            var line = EntryHash.WriteLine(entry, out prevHash);
            _folder.AppendBytes(file, [.. line, (byte)'\n']);
        }
    }

    // The other gateway's file_rotated, the first entry of the file it rotated to (AUD-7).
    private JsonObject OtherFileRotated(string oldFile) => new()
    {
        ["type"] = "file_rotated",
        ["old_file"] = oldFile,
        ["old_last_hash"] = Text(ReadFolderChain(_folder.Root, out _)[^1], "hash"),
    };

    private byte[] ReadRecord() =>
        AuditOwnerRecord.Read(OwnerPath) ?? throw new InvalidOperationException("there is no owner record");

    private async Task WaitForRecordAsync(byte[] expected) =>
        await TestWriters.WaitForAsync(
            () => AuditOwnerRecord.Read(OwnerPath) is { } found && found.AsSpan().SequenceEqual(expected),
            () => $"the owner record holds {Show(AuditOwnerRecord.Read(OwnerPath))}, not {Show(expected)}");

    private static string Show(byte[]? record) =>
        record is null ? "nothing" : Encoding.ASCII.GetString(record).TrimEnd();

    // Waits until the writer waits on a timer due at that time from the start, then moves the clock there.
    private async Task AdvanceToTimerAsync(TimeSpan at)
    {
        await TestWriters.WaitForAsync(
            () => _time.HasTimerDueAt(at), () => $"no timer due at {at}; the clock is at {_time.Elapsed}");
        _time.Advance(at - _time.Elapsed);
    }

    // Moves the clock on a second at a time, each time once the writer waits on a timer.
    private async Task StepAsync(int seconds)
    {
        for (var step = 0; step < seconds; step++)
        {
            await TestWriters.WaitForAsync(
                () => _time.PendingTimerCount > 0, () => $"the writer waits on no timer at {_time.Elapsed}");
            _time.Advance(_second);
        }
    }

    // StepAsync, then waits until the writer, which waits for the owner record, has read it at the last step and waits
    // for its next poll, so that a record the test writes next is first seen at that poll.
    private async Task StepAndSettleAsync(int seconds)
    {
        await StepAsync(seconds);
        var next = _time.Elapsed + _second;
        await TestWriters.WaitForAsync(
            () => _time.HasTimerDueAt(next), () => $"no poll due at {next}; the clock is at {_time.Elapsed}");
    }

    // The other gateway took the folder over and was killed: the writer stops writing at its next heartbeat (5 s, after
    // the sync at 1 s), and takes the record over once it is stale, 40 s later. The writer logs audit_owner_rejoined
    // just after it shows itself ready, on the thread pool, so that is waited for, never read at once.
    private async Task RejoinOnceStaleAsync(AuditWriter writer)
    {
        await AdvanceToTimerAsync(_second);
        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForOwner, () => $"{writer.State}");
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));
        await WaitForEventAsync("audit_owner_rejoined");
        Assert.Equal(TimeSpan.FromSeconds(45), _time.Elapsed);
    }

    // Waits in real time until the operating log holds the event: the writer logs on its own task, which the clock's
    // timers run on the thread pool, so a line may come just after the state the test saw.
    private async Task WaitForEventAsync(string eventName) =>
        await TestWriters.WaitForAsync(
            () => _log.Records.Any(record => record.EventName == eventName), () => $"no {eventName}:\n{_log}");

    // Moves the clock on a second at a time, each time once the writer waits on a timer, until the condition holds.
    private async Task StepUntilAsync(AuditWriter writer, Func<bool> done, TimeSpan until)
    {
        while (!done())
        {
            Assert.True(_time.Elapsed < until, $"not done at {_time.Elapsed}: {writer.State}");
            await TestWriters.WaitForAsync(
                () => done() || _time.PendingTimerCount > 0,
                () => $"the writer waits on no timer at {_time.Elapsed}: {writer.State}");
            if (!done())
            {
                _time.Advance(_second);
            }
        }
    }

    // Section 7.5: a chain that a reopening refused is read again at each retry and refused again, with nothing
    // changed. The clock moves on a second at a time, each time once the writer waits on a timer, until the writer has
    // opened the chain three more times (each opening runs the write check first, the only write check while the
    // writer is not ready) and waits again, which it does only once the opening has ended; the state then still gives
    // the reason.
    private async Task StaysRefusedAsync(AuditWriter writer, Func<int> openings, string reason)
    {
        var target = openings() + 3;
        var until = _time.Elapsed + TimeSpan.FromSeconds(30);
        while (true)
        {
            await TestWriters.WaitForAsync(
                () => _time.PendingTimerCount > 0,
                () => $"the writer waits on no timer at {_time.Elapsed}: {writer.State}");
            if (openings() >= target)
            {
                break;
            }

            Assert.True(_time.Elapsed < until, $"{openings()} openings at {_time.Elapsed}: {writer.State}");
            _time.Advance(_second);
        }

        Assert.Equal(target, openings());
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.Equal(reason, writer.State.Reason);
    }

    private async Task StepUntilReadyAsync(AuditWriter writer, TimeSpan until)
    {
        while (!writer.State.IsReady)
        {
            Assert.True(_time.Elapsed < until, $"not ready at {_time.Elapsed}: {writer.State}");
            await TestWriters.WaitForAsync(
                () => writer.State.IsReady || _time.PendingTimerCount > 0,
                () => $"the writer waits on no timer at {_time.Elapsed}: {writer.State}");
            if (!writer.State.IsReady)
            {
                _time.Advance(_second);
            }
        }
    }

    // The fake clock, moved on by the test's action just before the next time the writer reads the UTC time, which it
    // does only to stamp an entry (ts): the clock then moves while a batch is being made.
    private sealed class JumpingTime(FakeTime inner) : TimeProvider
    {
        private Action? _beforeNextUtcNow;

        public Action? BeforeNextUtcNow
        {
            get => Volatile.Read(ref _beforeNextUtcNow);
            set => Volatile.Write(ref _beforeNextUtcNow, value);
        }

        public override long TimestampFrequency => inner.TimestampFrequency;

        public override long GetTimestamp() => inner.GetTimestamp();

        public override DateTimeOffset GetUtcNow()
        {
            Interlocked.Exchange(ref _beforeNextUtcNow, null)?.Invoke();
            return inner.GetUtcNow();
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            inner.CreateTimer(callback, state, dueTime, period);
    }
}
