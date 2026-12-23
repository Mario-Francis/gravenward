using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T11: AUD-8, one writer fed by a queue, and AUD-9 "cannot write" outcomes (queue full, write failure). T12: a write
// failure makes the writer faulted until a retry recovers it (AuditFaultTests).
public sealed class AuditWriterAppendTests : IDisposable
{
    private const int _concurrentCallers = 200;

    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task AppendCompletesWithSeqAndHashOnceTheLineIsInTheFile()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));

        var result = await writer.AppendAsync(
            new JsonObject { ["type"] = "test", ["route_id"] = "records", ["roles"] = new JsonArray("a", "b") },
            TestContext.Current.CancellationToken);

        Assert.Equal(AuditAppendStatus.Written, result.Status);
        Assert.Equal(2, result.Seq);
        var entries = ReadChain(_folder.FirstLogPath);
        var written = entries[^1];
        Assert.Equal(result.Hash, Text(written, "hash"));
        Assert.Equal("records", Text(written, "route_id"));
        Assert.Equal("a,b", Joined(written["roles"]!.AsArray().Select(role => role!.GetValue<string>())));
    }

    [Theory]
    [InlineData("v")]
    [InlineData("seq")]
    [InlineData("ts")]
    [InlineData("instance_id")]
    [InlineData("prev_hash")]
    [InlineData("hash")]
    public async Task ReservedFieldsAreRefused(string name)
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        var entry = new JsonObject { ["type"] = "test", [name] = "x" };

        var ex = await Assert.ThrowsAsync<ArgumentException>(
            async () => await writer.AppendAsync(entry, TestContext.Current.CancellationToken));

        Assert.Equal("entryFields", ex.ParamName);
        Assert.Contains(name, ex.Message, StringComparison.Ordinal);
        Assert.Equal(2, ReadChain(_folder.FirstLogPath).Count);
    }

    [Fact]
    public async Task EntryNeedsAStringType()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        var cancellationToken = TestContext.Current.CancellationToken;

        foreach (var entry in new[]
        {
            new JsonObject { ["route_id"] = "records" },
            new JsonObject { ["type"] = 1 },
            new JsonObject { ["type"] = "" },
            new JsonObject { ["type"] = new JsonObject() },
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(async () => await writer.AppendAsync(entry, cancellationToken));
        }

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await writer.AppendAsync(null!, cancellationToken));
        Assert.Equal(2, ReadChain(_folder.FirstLogPath).Count);
    }

    [Fact]
    public async Task EntryWithNoCanonicalFormIsRefusedAndTheWriterStaysReady()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        var cancellationToken = TestContext.Current.CancellationToken;

        var fraction = await writer.AppendAsync(new JsonObject { ["type"] = "test", ["n"] = 1.5 }, cancellationToken);
        var nullValue = await writer.AppendAsync(new JsonObject { ["type"] = "test", ["sub"] = null }, cancellationToken);
        var loneSurrogate = await writer.AppendAsync(new JsonObject { ["type"] = "test", ["sub"] = "\ud800" }, cancellationToken);
        var tooLong = await writer.AppendAsync(
            new JsonObject { ["type"] = "test", ["text"] = new string('x', AuditWriter.MaxLineBytes) },
            cancellationToken);
        var next = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);

        Assert.Equal(AuditAppendStatus.InvalidEntry, fraction.Status);
        Assert.Equal(AuditAppendStatus.InvalidEntry, nullValue.Status);
        Assert.Equal(AuditAppendStatus.InvalidEntry, loneSurrogate.Status);
        Assert.Equal(AuditAppendStatus.InvalidEntry, tooLong.Status);
        Assert.Equal(AuditAppendResult.Written(2, next.Hash!), next);
        Assert.Equal(AuditWriterStatus.Ready, writer.State.Status);
        Assert.Equal(3, ReadChain(_folder.FirstLogPath).Count);
    }

    [Fact]
    public async Task UnicodeNoncharactersAreWritten()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));

        var result = await writer.AppendAsync(
            new JsonObject { ["type"] = "test", ["sub"] = "\uFFFE\uFDD0" },
            TestContext.Current.CancellationToken);

        Assert.True(result.IsWritten);
        Assert.Equal("\uFFFE\uFDD0", Text(ReadChain(_folder.FirstLogPath)[^1], "sub"));
    }

    [Fact]
    public async Task TwoHundredConcurrentCallersGiveOneValidChain()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        var go = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var callers = Enumerable.Range(0, _concurrentCallers)
            .Select(caller => Task.Run(
                async () =>
                {
                    await go.Task;
                    var entry = new JsonObject { ["type"] = "test", ["caller"] = caller };
                    return (Caller: caller, Result: await writer.AppendAsync(entry, cancellationToken));
                },
                cancellationToken))
            .ToArray();
        go.SetResult();
        var results = await Task.WhenAll(callers);

        Assert.All(results, outcome => Assert.Equal(AuditAppendStatus.Written, outcome.Result.Status));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal(_concurrentCallers + 2, entries.Count);
        Assert.Equal(
            Enumerable.Range(2, _concurrentCallers).Select(seq => (long)seq),
            results.Select(outcome => outcome.Result.Seq).Order());
        foreach (var (caller, result) in results)
        {
            var entry = entries[(int)result.Seq];
            Assert.Equal(caller, Number(entry, "caller"));
            Assert.Equal(result.Hash, Text(entry, "hash"));
        }
    }

    [Fact]
    public async Task FullQueueFailsAtOnce()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var options = TestWriters.Options(_folder.Root, queueCapacity: 1, openLog: path => log = new ControlledStream(path));
        await using var writer = await TestWriters.StartAsync(options);

        log!.Hold();
        var first = writer.AppendAsync(new JsonObject { ["type"] = "first" }, cancellationToken).AsTask();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var second = writer.AppendAsync(new JsonObject { ["type"] = "second" }, cancellationToken).AsTask();
        var third = await writer.AppendAsync(new JsonObject { ["type"] = "third" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.QueueFull), third);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);

        // Section 7.5: not ready, but not failed either.
        Assert.Equal(AuditWriterStatus.Ready, writer.State.Status);
        Assert.True(writer.State.QueueFull);
        Assert.False(writer.State.IsReady);

        log.Release();
        Assert.Equal(2, (await first).Seq);
        Assert.Equal(3, (await second).Seq);
        Assert.Equal("chain_start,gateway_start,first,second", Types(ReadChain(_folder.FirstLogPath)));
        Assert.True(writer.State.IsReady);
    }

    // Section 7.5: a refused append turns readiness false; it turns true again on its own once a write has succeeded
    // and the queue is below half full, and not while the queue is still at or above half. One entry per write lets
    // the test step through the queue.
    [Fact]
    public async Task FullQueueRecoversReadinessOnceItDrainsBelowHalf()
    {
        const int capacity = 4;
        var cancellationToken = TestContext.Current.CancellationToken;
        using var operatingLog = new TestLog();
        ControlledStream? log = null;
        var options = TestWriters.Options(
            _folder.Root,
            log: operatingLog,
            queueCapacity: capacity,
            openLog: path => log = new ControlledStream(path),
            maxBatchEntries: 1);
        await using var writer = await TestWriters.StartAsync(options);

        Task<AuditAppendResult> Append(string type) =>
            writer.AppendAsync(new JsonObject { ["type"] = type }, cancellationToken).AsTask();

        log!.Hold();
        var a = Append("a");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Task<AuditAppendResult>[] queued = [Append("b"), Append("c"), Append("d"), Append("e")];

        // A full queue alone does not change readiness; the append it refuses does.
        Assert.True(writer.State.IsReady);
        var refused = await Append("f");
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.QueueFull), refused);
        AssertQueueFull(writer);

        // a is written; b waits in its write, and c, d and e (3 of 4) are still queued.
        log.ReleaseOne();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(2, (await a).Seq);
        AssertQueueFull(writer);

        // b is written; d and e (2 of 4, half) are still queued.
        log.ReleaseOne();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(3, (await queued[0]).Seq);
        AssertQueueFull(writer);

        // c is written; only e (1 of 4) is still queued: ready again, though d's write is still waiting.
        log.ReleaseOne();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(4, (await queued[1]).Seq);
        Assert.Equal(AuditWriterState.Ready, writer.State);
        Assert.True(writer.State.IsReady);

        // It stays ready as the queue fills past half again (3 of 4), because no append has been refused since.
        Task<AuditAppendResult>[] more = [Append("g"), Append("h")];
        Assert.True(writer.State.IsReady);

        log.Release();
        foreach (var pending in queued.Skip(2).Concat(more))
        {
            Assert.True((await pending).IsWritten);
        }

        Assert.True(writer.State.IsReady);
        Assert.Equal("chain_start,gateway_start,a,b,c,d,e,g,h", Types(ReadChain(_folder.FirstLogPath)));
        Assert.Equal(
            "gravenward: audit: not ready: the audit queue is full (4 entries); appends are refused until there is room (AUD-9)"
                + "|gravenward: audit: the audit queue is below half full again (AUD-9)",
            string.Join("|", operatingLog.Lines));
    }

    // A write failure is not a full queue: the writer is faulted, and appends fail at once until a retry, 5 s on, has
    // recovered the folder.
    [Fact]
    public async Task WriteFailureFaultsTheWriterAndLaterAppendsFailAtOnce()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var operatingLog = new TestLog();
        ControlledStream? log = null;
        var options = TestWriters.Options(_folder.Root, log: operatingLog, openLog: path => log = new ControlledStream(path));
        await using var writer = await TestWriters.StartAsync(options);

        log!.Fault = new IOException("No space left on device");
        var failed = await writer.AppendAsync(new JsonObject { ["type"] = "test", ["sub"] = "secret-subject" }, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), failed);
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.False(writer.State.IsReady);
        Assert.Contains("No space left on device", writer.State.Reason, StringComparison.Ordinal);

        // Fails fast: nothing more reaches the file before the retry, even once the disk would take it again.
        log.Fault = null;
        var later = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), later);
        Assert.Equal(2, ReadChain(_folder.FirstLogPath).Count);

        // The reason and the operating log never hold entry contents (AUD-11).
        Assert.DoesNotContain("secret-subject", writer.State.Reason, StringComparison.Ordinal);
        var line = Assert.Single(operatingLog.Lines);
        Assert.StartsWith("gravenward: audit: not ready: cannot write to ", line, StringComparison.Ordinal);
        Assert.EndsWith("; trying again every 5 s (AUD-9)", line, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-subject", line, StringComparison.Ordinal);
    }

    // Only DisposeAsync stops the writer: a cancellation from anywhere else is a write failure like any other.
    [Fact]
    public async Task WriteThatThrowsOperationCanceledFaultsTheWriter()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, openLog: path => log = new ControlledStream(path)));

        log!.Fault = new OperationCanceledException();
        var failed = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)
            .AsTask()
            .WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), failed);
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.Equal($"cannot write to {_folder.FirstLogPath}: OperationCanceledException", writer.State.Reason);
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
            await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken));
    }

    // A fault the loop does not expect still answers every entry in hand: here one entry is in the batch being built
    // (not yet written), the next is being formatted when the clock throws, and one more is still queued.
    [Fact]
    public async Task UnexpectedFaultInTheWriteLoopAnswersEveryEntryAndFailsTheWriter()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var time = new ManualTime();
        ControlledStream? log = null;
        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, time, openLog: path => log = new ControlledStream(path)));

        Task<AuditAppendResult> Append(string type) =>
            writer.AppendAsync(new JsonObject { ["type"] = type }, cancellationToken).AsTask();

        log!.Hold();
        var first = Append("first");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Task<AuditAppendResult>[] after = [Append("second"), Append("third"), Append("fourth")];
        time.FailAfter(1, new InvalidOperationException("The clock is broken."));
        log.Release();

        Assert.True((await first.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        foreach (var pending in after)
        {
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
                await pending.WaitAsync(TestWriters.Timeout, cancellationToken));
        }

        Assert.Equal(AuditWriterStatus.Failed, writer.State.Status);
        Assert.Equal("the audit writer stopped on an unexpected InvalidOperationException", writer.State.Reason);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await Append("later"));
        Assert.Equal("chain_start,gateway_start,first", Types(ReadChain(_folder.FirstLogPath)));
    }

    // A batch stops taking entries once 1 MiB of lines is buffered, but always takes one.
    [Fact]
    public async Task BatchStopsTakingEntriesAfterOneMebibyte()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, openLog: path => log = new ControlledStream(path)));
        var text = new string('x', 600_000);

        log!.Hold();
        var first = writer.AppendAsync(new JsonObject { ["type"] = "first" }, cancellationToken).AsTask();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var big = Enumerable.Range(0, 3)
            .Select(_ => writer.AppendAsync(new JsonObject { ["type"] = "big", ["text"] = text }, cancellationToken).AsTask())
            .ToArray();
        log.Release();

        Assert.True((await first).IsWritten);
        foreach (var pending in big)
        {
            Assert.True((await pending).IsWritten);
        }

        // The start entries, first, then two big lines (over 1 MiB together), then the third.
        Assert.Equal("2,1,2,1", string.Join(",", log.LinesPerWrite));
        Assert.Equal("chain_start,gateway_start,first,big,big,big", Types(ReadChain(_folder.FirstLogPath)));
    }

    [Fact]
    public async Task AppendBeforeTheWriterIsReadyIsNotWritten()
    {
        await using var writer = new AuditWriter(TestWriters.Options(_folder.Root));

        var result = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, TestContext.Current.CancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady), result);
        Assert.Equal(AuditWriterStatus.NotStarted, writer.State.Status);

        // Nothing in the folder is touched before Start.
        Assert.Empty(_folder.FileNames());
    }

    [Fact]
    public async Task DisposeWritesQueuedEntriesThenRefusesMore()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, openLog: path => log = new ControlledStream(path)));

        log!.Hold();
        var first = writer.AppendAsync(new JsonObject { ["type"] = "first" }, cancellationToken).AsTask();
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var second = writer.AppendAsync(new JsonObject { ["type"] = "second" }, cancellationToken).AsTask();
        var disposing = writer.DisposeAsync().AsTask();

        Assert.Equal(AuditWriterStatus.Stopped, writer.State.Status);
        var refused = await writer.AppendAsync(new JsonObject { ["type"] = "third" }, cancellationToken);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Stopped), refused);

        log.Release();
        await disposing.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.True((await first).IsWritten);
        Assert.True((await second).IsWritten);
        Assert.Equal("chain_start,gateway_start,first,second", Types(ReadChain(_folder.FirstLogPath)));

        // The lock is released.
        await using var lockFile = new FileStream(_folder.LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        await writer.DisposeAsync();
    }

    private static void AssertQueueFull(AuditWriter writer)
    {
        var state = writer.State;
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.True(state.QueueFull);
        Assert.False(state.IsReady);
        Assert.Contains("the audit queue became full (4 entries)", state.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StartTwiceIsRefused()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));

        Assert.Throws<InvalidOperationException>(writer.Start);
    }
}
