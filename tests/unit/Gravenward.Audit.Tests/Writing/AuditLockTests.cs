using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T11: AUD-13, one writer per folder. Two writers in one process contend for the lock just as two processes do, because
// the lock is held per open file (the first test checks that on this platform).
public sealed class AuditLockTests : IDisposable
{
    private static readonly TimeSpan _stillWaiting = TimeSpan.FromMilliseconds(500);

    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void ExclusiveOpenRefusesASecondOpenInTheSameProcess()
    {
        using var first = AuditLock.Open(_folder.LockPath);

        var ex = Assert.Throws<IOException>(() => AuditLock.Open(_folder.LockPath));

        Assert.True(AuditLock.IsHeldElsewhere(ex), $"HResult {ex.HResult}");
    }

    [Fact]
    public void OtherOpenFailuresAreNotALockHeldElsewhere()
    {
        var missing = Assert.ThrowsAny<IOException>(() => AuditLock.Open(_folder.PathOf(Path.Combine("missing", "gravenward.lock"))));

        Assert.False(AuditLock.IsHeldElsewhere(missing));
        Assert.False(AuditLock.IsHeldElsewhere(new IOException("Input/output error", 5)));
    }

    [Fact]
    public async Task SecondWriterWaitsForTheLockAndThenContinuesTheChain()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var log = new TestLog();
        var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        await using var second = new AuditWriter(TestWriters.Options(_folder.Root, log: log));
        try
        {
            var before = _folder.ReadBytes("audit-000001.jsonl");
            second.Start();
            await WaitForAsync(() => second.State.Status == AuditWriterStatus.WaitingForLock);

            // Many retries later it is still waiting, has said so once, and has written nothing.
            await Task.Delay(_stillWaiting, cancellationToken);
            Assert.Equal(AuditWriterStatus.WaitingForLock, second.State.Status);
            Assert.False(second.State.IsReady);
            Assert.False(second.Started.IsCompleted);
            var waiting = Assert.Single(log.Lines);
            Assert.Equal(
                $"gravenward: audit: another process holds the lock on {_folder.LockPath}; not ready until it is released (AUD-13)",
                waiting);
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.NotReady),
                await second.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken));
            Assert.Equal(before, _folder.ReadBytes("audit-000001.jsonl"));

            Assert.True((await first.AppendAsync(new JsonObject { ["type"] = "from-first" }, cancellationToken)).IsWritten);
        }
        finally
        {
            await first.DisposeAsync();
        }

        var state = await second.Started.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.Equal($"gravenward: audit: took the lock on {_folder.LockPath}", log.Lines[^1]);
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,from-first,gateway_start", Types(entries));
    }

    [Fact]
    public async Task DisposeWhileWaitingForTheLockStops()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        var second = new AuditWriter(TestWriters.Options(_folder.Root));
        second.Start();
        await WaitForAsync(() => second.State.Status == AuditWriterStatus.WaitingForLock);

        await second.DisposeAsync().AsTask().WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(AuditWriterStatus.Stopped, second.State.Status);
        Assert.Equal(AuditWriterStatus.Stopped, (await second.Started).Status);
        Assert.Equal(AuditWriterStatus.Ready, first.State.Status);
        Assert.Equal(2, ReadChain(_folder.FirstLogPath).Count);
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TestWriters.Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "timed out");
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }
    }
}
