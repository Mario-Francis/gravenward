using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T21, AUD-13 and section 7.5: the owner record guards the chain where operating-system locks do not reach across
// hosts. A start with no record, or after a clean stop, which removes it, goes on at once. Another gateway's record is
// watched by the writer's own clock and taken over only once it has not changed for 30 s, then read back two intervals
// later. The holder reads it back before each heartbeat and stops writing for good once it is not its own. Another
// gateway is played by the test, which writes the record as one would; the clock is a fake one the test moves.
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

    // A first start creates the record and goes on at once: the clock never moves here, so a wait would never end.
    [Fact]
    public async Task EmptyFolderTakesTheRecordAtOnceAndACleanStopRemovesIt()
    {
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            Assert.Equal(_boot, writer.BootId);
            Assert.Equal(TimeSpan.Zero, _time.Elapsed);
            Assert.Equal(AuditOwnerRecord.Format(_boot, 0), ReadRecord());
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
        await AdvanceToTimerAsync(_heartbeat);
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 8));
    }

    // Every 5 seconds the holder reads the record back and writes it with the counter one higher.
    [Fact]
    public async Task HeartbeatRaisesTheCounterEveryInterval()
    {
        await using var writer = await TestWriters.StartAsync(Options());

        for (var beat = 1; beat <= 3; beat++)
        {
            await AdvanceToTimerAsync(beat * _heartbeat);
            await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, beat));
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
                $"the owner record {OwnerPath} holds another gateway's record; not ready until it has not changed for "
                    + "30 s (AUD-13)",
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
        Assert.Equal(
            $"the owner record {OwnerPath} holds another gateway's record; not ready until it has not changed for 30 s "
                + "(AUD-13)"
                + $"|the owner record {OwnerPath} has not changed for 30 s: taking the audit folder over, and reading "
                + "the record back in 10 s (AUD-13)"
                + $"|took the owner record {OwnerPath}",
            string.Join("|", _log.Lines));

        // The first heartbeat comes at once, the takeover's write being two intervals old.
        await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, 1));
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
            $"another gateway wrote the owner record {OwnerPath} during the takeover; still not ready, and watching "
                + "the record again (AUD-13)",
            _log.Lines[^1]);
        Assert.Equal(AuditWriterStatus.WaitingForOwner, writer.State.Status);
        Assert.Equal(winner, ReadRecord());
        Assert.False(File.Exists(_folder.FirstLogPath));

        // Had the winner crashed at once, its record would be stale 30 s from the read back.
        await StepUntilReadyAsync(writer, TimeSpan.FromMinutes(2));

        Assert.Equal(TimeSpan.FromSeconds(80), _time.Elapsed);
        Assert.Equal("took the owner record " + OwnerPath, _log.Lines[^1]);
    }

    // The holder reads the record back before each heartbeat. Another boot ID there means another gateway has taken
    // the folder over: the writer stops at once, writes nothing more, says why, and leaves the record alone.
    [Fact]
    public async Task HolderThatFindsAnotherBootIdStopsWritingAtOnce()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await TestWriters.StartAsync(Options());
        try
        {
            var before = await writer.AppendAsync(new JsonObject { ["type"] = "before" }, cancellationToken);
            Assert.True(before.IsWritten);
            var taken = AuditOwnerRecord.Format(_other, 0);
            AuditOwnerRecord.Write(OwnerPath, taken);
            var logBefore = _folder.ReadBytes("audit-000001.jsonl");

            // The sync a second after the entry, then the heartbeat.
            await AdvanceToTimerAsync(_second);
            await AdvanceToTimerAsync(_heartbeat);
            await TestWriters.WaitForAsync(
                () => writer.State.Status == AuditWriterStatus.Failed, () => $"{writer.State}");

            var reason = $"the owner record {OwnerPath} no longer holds this gateway's record: another gateway may "
                + "have taken over the audit folder, so this one writes nothing more (AUD-13)";
            Assert.Equal(reason, writer.State.Reason);
            Assert.False(writer.State.IsReady);
            Assert.Equal($"not ready: {reason}", _log.Lines[^1]);
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
                await writer.AppendAsync(new JsonObject { ["type"] = "after" }, cancellationToken));
            Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
            Assert.Equal(taken, ReadRecord());
        }
        finally
        {
            await writer.DisposeAsync();
        }

        Assert.Equal(AuditOwnerRecord.Format(_other, 0), ReadRecord());
        Assert.Equal("chain_start,gateway_start,before", Types(ReadChain(_folder.FirstLogPath)));
    }

    // A holder paused past the stale time (as by SIGSTOP) may have been taken over meanwhile: when it runs again, the
    // heartbeat is overdue and comes before anything it writes, so an entry that arrives then is never written.
    [Fact]
    public async Task PausedHolderThatWasTakenOverWritesNothingMore()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await TestWriters.StartAsync(Options());
        var logBefore = _folder.ReadBytes("audit-000001.jsonl");

        // Paused for 45 s, during which another gateway found the record stale and took the folder over.
        AuditOwnerRecord.Write(OwnerPath, AuditOwnerRecord.Format(_other, 0));
        _time.Advance(TimeSpan.FromSeconds(45));
        var result = await writer.AppendAsync(new JsonObject { ["type"] = "late" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), result);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Failed, () => $"{writer.State}");
        Assert.Contains("no longer holds this gateway's record", writer.State.Reason, StringComparison.Ordinal);
        Assert.Equal(logBefore, _folder.ReadBytes("audit-000001.jsonl"));
        Assert.Equal(AuditOwnerRecord.Format(_other, 0), ReadRecord());
    }

    // Paused between reading its record back and writing the next one, a holder could write over another gateway's
    // takeover. So a heartbeat written later than the stale time less one interval after the one before stops the
    // writer too, though the record was still its own when read: the other gateway, if there is one, then stops at its
    // own next heartbeat, and nobody writes rather than two.
    [Fact]
    public async Task HeartbeatLongAfterTheOneBeforeStopsTheWriter()
    {
        await using var writer = await TestWriters.StartAsync(Options());

        _time.Advance(TimeSpan.FromSeconds(26));
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Failed, () => $"{writer.State}");

        Assert.Equal(
            $"the owner record {OwnerPath} was written 26 s after the heartbeat before, long enough for a takeover: "
                + "another gateway may have taken over the audit folder, so this one writes nothing more (AUD-13)",
            writer.State.Reason);
        await writer.DisposeAsync();

        // Its own, but no longer held, so the stop leaves it for the stale time to pass.
        Assert.Equal(AuditOwnerRecord.Format(_boot, 1), ReadRecord());
    }

    // A removed record is not this writer's either.
    [Fact]
    public async Task HolderWhoseRecordIsGoneStopsWriting()
    {
        await using var writer = await TestWriters.StartAsync(Options());
        _folder.Delete(AuditFolder.OwnerFileName);

        await AdvanceToTimerAsync(_heartbeat);
        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Failed, () => $"{writer.State}");

        Assert.StartsWith($"the owner record {OwnerPath} is gone: ", writer.State.Reason, StringComparison.Ordinal);
        Assert.False(File.Exists(OwnerPath));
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
            await WaitForRecordAsync(AuditOwnerRecord.Format(_boot, beat));
        }

        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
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

    // The writer's own intervals (section 7.5), the fake clock, and a log stream the test can fail.
    private AuditWriterOptions Options(TimeSpan? retryInterval = null) => TestWriters.Options(
        _folder.Root,
        _time,
        _log,
        openLog: path => _stream = new ControlledStream(path),
        retryInterval: retryInterval,
        ownerHeartbeatInterval: _heartbeat,
        ownerStaleAfter: _stale,
        ownerPollInterval: _second,
        bootId: _boot);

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
}
