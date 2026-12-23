using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T13, section 7.7: once the queue is 90% full, deny entries are dropped and counted rather than queued, so that denies
// cannot crowd out allowed requests. A drop does not make the writer not ready (section 7.5). Once there is room again
// the count goes into one denies_dropped entry, which comes before gateway_stop.
public sealed class AuditDenyDropTests : IDisposable
{
    private const int _capacity = 10;

    private readonly TestAuditFolder _folder = new();
    private readonly TestLog _writerLog = new();
    private ControlledStream? _log;

    public void Dispose()
    {
        _folder.Dispose();
        _writerLog.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task DeniesPastNinetyPercentAreDroppedAndCountedInOneEntryOnceThereIsRoom()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync();
        var log = _log!;
        log.Hold();
        var held = Append(writer, "held");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);

        // 9 of 10 are queued; from then on every deny is dropped.
        var queued = Enumerable.Range(0, 9).Select(_ => AppendDeny(writer)).ToList();
        var dropped = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => AppendDeny(writer)));

        Assert.All(dropped, result => Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Dropped), result));
        Assert.Equal(3, writer.DeniesDropped);
        Assert.True(writer.State.IsReady, writer.State.Reason);

        // An allowed request's entry still has room.
        var allowed = Append(writer, "allow");
        Assert.False(allowed.IsCompleted);
        log.Release();

        Assert.True((await held.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        Assert.All(await Task.WhenAll(queued).WaitAsync(TestWriters.Timeout, cancellationToken), result => Assert.True(result.IsWritten));
        Assert.True((await allowed.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        await TestWriters.WaitForAsync(
            () => ReadEntries(_folder.FirstLogPath).Count == 2 + 1 + 9 + 1 + 1,
            () => Types(ReadEntries(_folder.FirstLogPath)));

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal(
            Joined(["chain_start", "gateway_start", "held", .. Enumerable.Repeat("deny", 9), "allow", "denies_dropped"]),
            Types(entries));
        var record = entries[^1];
        Assert.Equal(3, Number(record, "count"));
        Assert.Equal(
            "count,hash,instance_id,prev_hash,seq,ts,type,v",
            Joined(record.Select(member => member.Key).Order(StringComparer.Ordinal)));
        Assert.DoesNotContain(_writerLog.Lines, line => line.Contains("full", StringComparison.Ordinal));
    }

    // Nothing follows gateway_stop, so drops still to be recorded are recorded before it.
    [Fact]
    public async Task DroppedDeniesAreRecordedBeforeTheLastEntry()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync();
        var log = _log!;
        log.Hold();
        var held = Append(writer, "held");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        var queued = Enumerable.Range(0, 9).Select(_ => AppendDeny(writer)).ToList();
        Assert.Equal(AuditAppendStatus.Dropped, (await AppendDeny(writer)).Status);
        Assert.Equal(AuditAppendStatus.Dropped, (await AppendDeny(writer)).Status);

        var last = writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken).AsTask();
        Assert.Equal(AuditAppendStatus.Stopped, (await AppendDeny(writer)).Status);
        log.Release();

        Assert.True((await last.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        Assert.True((await held).IsWritten);
        Assert.All(await Task.WhenAll(queued), result => Assert.True(result.IsWritten));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal(
            Joined(["chain_start", "gateway_start", "held", .. Enumerable.Repeat("deny", 9), "denies_dropped", "gateway_stop"]),
            Types(entries));
        Assert.Equal(2, Number(entries[^2], "count"));
        Assert.Equal(2, writer.DeniesDropped);
    }

    [Fact]
    public async Task DenyIsQueuedBelowNinetyPercentAndNothingIsRecordedWhenNoneWasDropped()
    {
        await using var writer = await StartAsync();
        Assert.True((await AppendDeny(writer)).IsWritten);
        await writer.DisposeAsync();

        Assert.Equal(0, writer.DeniesDropped);
        Assert.Equal("chain_start,gateway_start,deny", Types(ReadChain(_folder.FirstLogPath)));
    }

    // A writer that cannot write refuses a deny as it does any other entry; only a full queue drops one.
    [Fact]
    public async Task DenyIsRefusedNotDroppedWhileTheWriterCannotWrite()
    {
        await using var writer = await StartAsync();
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendStatus.Failed, (await Append(writer, "lost")).Status);

        var refused = await AppendDeny(writer);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), refused);
        Assert.Equal(0, writer.DeniesDropped);
    }

    private Task<AuditWriter> StartAsync() =>
        TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            log: _writerLog,
            queueCapacity: _capacity,
            openLog: path => _log = new ControlledStream(path),
            retryInterval: TimeSpan.FromMinutes(1)));

    private static Task<AuditAppendResult> Append(AuditWriter writer, string type) =>
        writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken).AsTask();

    private static Task<AuditAppendResult> AppendDeny(AuditWriter writer) =>
        writer.AppendDroppableAsync(new JsonObject { ["type"] = "deny" }, TestContext.Current.CancellationToken).AsTask();
}
