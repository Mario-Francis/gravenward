using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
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
            var waiting = Assert.Single(log.Records);
            Assert.Equal(LogLevel.Warning, waiting.Level);
            Assert.Equal("audit_lock_held_elsewhere", waiting.EventName);
            Assert.Equal(
                $"the audit lock on {_folder.LockPath} is held elsewhere; not ready until it is released (AUD-13)",
                waiting.Message);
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
        Assert.Equal($"took the lock on {_folder.LockPath}", log.Lines[^1]);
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

    // AUD-13 fails closed: where a second open of the lock file is not refused, the lock protects nothing, so the writer
    // does not start. The opener stands in for a file system that ignores flock, or DOTNET_SYSTEM_IO_DISABLEFILELOCKING.
    [Fact]
    public async Task LockThatIsNotEnforcedFailsTheWriter()
    {
        using var log = new TestLog();
        static FileStream Unenforced(string path) => new(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, log: log, openLock: Unenforced),
            AuditWriterStatus.Failed);

        Assert.Equal($"the file system does not enforce the audit lock on {_folder.LockPath} (AUD-13)", writer.State.Reason);
        Assert.False(writer.State.IsReady);
        Assert.Equal($"not ready: {writer.State.Reason}", Assert.Single(log.Lines));
        Assert.Equal("gravenward.lock", Joined(_folder.FileNames()));
    }

    [Fact]
    public async Task LockCheckThatCannotOpenTheFileFailsTheWriter()
    {
        var opens = 0;
        FileStream SecondOpenDenied(string path) =>
            Interlocked.Increment(ref opens) == 1 ? AuditLock.Open(path) : throw new UnauthorizedAccessException("Access to the path is denied.");

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, openLock: SecondOpenDenied),
            AuditWriterStatus.Failed);

        Assert.Equal($"cannot check the lock on {_folder.LockPath}: Access to the path is denied.", writer.State.Reason);
        Assert.Equal("gravenward.lock", Joined(_folder.FileNames()));
    }

    // A writer disposed just as it takes the lock lets the lock go and writes nothing.
    [Fact]
    public async Task DisposeAsTheLockIsTakenWritesNothingAndReleasesTheLock()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        AuditWriter? writer = null;
        Task? disposing = null;
        FileStream OpenThenDispose(string path)
        {
            var lockFile = AuditLock.Open(path);
            disposing ??= writer!.DisposeAsync().AsTask();
            return lockFile;
        }

        writer = new AuditWriter(TestWriters.Options(_folder.Root, openLock: OpenThenDispose));
        try
        {
            writer.Start();
            var state = await writer.Started.WaitAsync(TestWriters.Timeout, cancellationToken);
            Assert.NotNull(disposing);
            await disposing.WaitAsync(TestWriters.Timeout, cancellationToken);

            Assert.Equal(AuditWriterStatus.Stopped, state.Status);
            Assert.Equal(AuditWriterStatus.Stopped, writer.State.Status);
            Assert.Equal("gravenward.lock", Joined(_folder.FileNames()));
            await using var released = AuditLock.Open(_folder.LockPath);
        }
        finally
        {
            await writer.DisposeAsync();
        }
    }

    // Logging never breaks the writer: here the wait for the lock and taking it are both logged.
    [Fact]
    public async Task OperatingLogThatThrowsNeverStopsTheWriter()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var log = new ThrowingLog();
        var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));
        await using var second = new AuditWriter(TestWriters.Options(_folder.Root, log: log));
        try
        {
            second.Start();
            await WaitForAsync(() => second.State.Status == AuditWriterStatus.WaitingForLock);
        }
        finally
        {
            await first.DisposeAsync();
        }

        var state = await second.Started.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.True(log.Calls >= 2, $"{log.Calls} log calls");
        Assert.True((await second.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)).IsWritten);
        Assert.Equal("chain_start,gateway_start,gateway_start,test", Types(ReadChain(_folder.FirstLogPath)));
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

    private sealed class ThrowingLog : ILogger, IDisposable
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Interlocked.Increment(ref _calls);
            throw new InvalidOperationException("The operating log is broken.");
        }

        public void Dispose()
        {
        }
    }
}
