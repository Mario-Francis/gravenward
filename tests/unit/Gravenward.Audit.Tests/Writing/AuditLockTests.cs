using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T11: AUD-13, one writer per folder. Two writers in one process contend for the lock just as two processes do, because
// the lock is held per open file (the first test checks that on this platform). T21: on Linux the lock is flock through
// libc, where EACCES (cifs) is held elsewhere too and any other errno fails closed.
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

    // On Linux the lock is flock through libc, and a refused flock is read by its errno: EWOULDBLOCK (11, a local file
    // system) and EACCES (13, how cifs refuses a lock held elsewhere) mean held elsewhere.
    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void FlockRefusedWithEwouldblockOrEaccesIsALockHeldElsewhere(int errno)
    {
        Assert.True(AuditLock.FlockRefusalIsHeld(errno));

        var ex = AuditLock.FlockRefused(errno);

        Assert.Equal(typeof(IOException), ex.GetType());
        Assert.StartsWith(
            $"the audit lock is held elsewhere: flock failed with errno {errno} (",
            ex.Message,
            StringComparison.Ordinal);
        if (OperatingSystem.IsLinux())
        {
            Assert.True(AuditLock.IsHeldElsewhere(ex));
        }
    }

    // Any other errno fails closed: the lock is not taken and the failure names the errno. EIO, EBADF, EINTR (after its
    // retries), EINVAL, ENOLCK and EOPNOTSUPP.
    [Theory]
    [InlineData(5)]
    [InlineData(9)]
    [InlineData(4)]
    [InlineData(22)]
    [InlineData(37)]
    [InlineData(95)]
    public void FlockRefusedWithAnyOtherErrnoIsAFailure(int errno)
    {
        Assert.False(AuditLock.FlockRefusalIsHeld(errno));

        var ex = AuditLock.FlockRefused(errno);

        Assert.False(AuditLock.IsHeldElsewhere(ex));
        Assert.StartsWith($"flock failed with errno {errno} (", ex.Message, StringComparison.Ordinal);
        Assert.EndsWith("; the audit lock was not taken", ex.Message, StringComparison.Ordinal);
    }

    // The lock taken through libc on Linux: the file is created with mode 0600, a second acquisition in this process is
    // held (EWOULDBLOCK here), .NET's own FileShare.None is refused too (the same flock), and the lock is free once the
    // first is closed. An open that fails is never held, whatever its errno.
    [Fact]
    public void OnLinuxTheLockIsTakenWithFlockAndASecondAcquisitionIsHeld()
    {
        Assert.SkipUnless(
            OperatingSystem.IsLinux() && NativeMethods.CanLockFile,
            "The lock is taken through libc only on Linux on x64, x86, Arm64 and Arm.");
        var path = _folder.LockPath;

        using (var first = AuditLock.Open(path))
        {
            if (OperatingSystem.IsLinux())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }

            var second = Assert.Throws<IOException>(() => AuditLock.Open(path));
            Assert.True(AuditLock.IsHeldElsewhere(second), second.Message);
            Assert.StartsWith(
                "the audit lock is held elsewhere: flock failed with errno 11 (",
                second.Message,
                StringComparison.Ordinal);

            var dotNet = Assert.Throws<IOException>(
                () => new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None));
            Assert.True(AuditLock.IsHeldElsewhere(dotNet), $"HResult {dotNet.HResult}");
        }

        using (var again = AuditLock.Open(path))
        {
            Assert.True(again.CanWrite);
        }

        var missingPath = _folder.PathOf(Path.Combine("missing", "gravenward.lock"));
        var missing = Assert.Throws<IOException>(() => AuditLock.Open(missingPath));
        Assert.False(AuditLock.IsHeldElsewhere(missing));
        Assert.StartsWith("open failed with errno 2 (", missing.Message, StringComparison.Ordinal);
    }

    // As on a cifs mount: the writer's own check is refused with EACCES, which is held elsewhere, so the lock is
    // enforced and the writer starts.
    [Fact]
    public async Task LockCheckRefusedWithEaccesStartsTheWriter()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "EACCES is read as held elsewhere on Linux only.");
        var opens = 0;
        FileStream SecondOpenRefusedAsOnCifs(string path) =>
            Interlocked.Increment(ref opens) == 1 ? AuditLock.Open(path) : throw AuditLock.FlockRefused(13);

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, openLock: SecondOpenRefusedAsOnCifs));

        Assert.True(writer.State.IsReady);
        Assert.Equal(2, opens);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // Section 7.5: a process that cannot get the lock retries every second and stays not ready. A flock refused with
    // another errno (as a cifs mount that reconnects answers EIO or ENOLCK), at the lock or at its check, or a check
    // whose open is denied, is not the lock held elsewhere and is not taken as the lock: the writer waits, says why,
    // writes nothing and is never failed, and once the lock can be taken and checked it starts.
    [Theory]
    [InlineData("lock")]
    [InlineData("check")]
    [InlineData("denied")]
    public async Task LockOrCheckThatFailsKeepsTheWriterWaitingUntilItWorks(string failing)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var log = new TestLog();
        var fail = 1;
        var failures = 0;
        FileStream Open(string path)
        {
            if (failing == "lock" && Volatile.Read(ref fail) == 1)
            {
                Interlocked.Increment(ref failures);
                throw AuditLock.FlockRefused(37);
            }

            try
            {
                return AuditLock.Open(path);
            }
            catch (IOException ex) when (AuditLock.IsHeldElsewhere(ex) && Volatile.Read(ref fail) == 1)
            {
                // The writer's own check: the lock is held by its first open.
                Interlocked.Increment(ref failures);
                throw failing == "check"
                    ? AuditLock.FlockRefused(5)
                    : (Exception)new UnauthorizedAccessException("Access to the path is denied.");
            }
        }

        await using var writer = new AuditWriter(TestWriters.Options(_folder.Root, log: log, openLock: Open));
        writer.Start();
        await WaitForAsync(() => Volatile.Read(ref failures) >= 3);

        var reason = writer.State.Reason!;
        Assert.Equal(AuditWriterStatus.WaitingForLock, writer.State.Status);
        Assert.False(writer.State.IsReady);
        Assert.False(writer.Started.IsCompleted);
        Assert.StartsWith(
            failing switch
            {
                "lock" => $"cannot open the lock file {_folder.LockPath}: flock failed with errno 37 (",
                "check" => $"cannot check the lock on {_folder.LockPath}: flock failed with errno 5 (",
                _ => $"cannot check the lock on {_folder.LockPath}: Access to the path is denied.; trying again",
            },
            reason,
            StringComparison.Ordinal);
        Assert.EndsWith("; trying again (AUD-13)", reason, StringComparison.Ordinal);
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.NotReady),
            await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken));
        Assert.False(File.Exists(_folder.InstanceIdPath));

        // A failed check let the lock go, so another writer could take it meanwhile.
        if (failing != "lock")
        {
            await WaitForAsync(LockIsFree);
        }

        Volatile.Write(ref fail, 0);
        var state = await writer.Started.WaitAsync(TestWriters.Timeout, cancellationToken);

        // Ready, and the folder holds one valid chain, as verify reads it, that the writer goes on writing.
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.True(
            (await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)).IsWritten);
        Assert.Equal("chain_start,gateway_start,test", Types(ReadFolderChain(_folder.Root)));
        Assert.DoesNotContain(log.Records, record => record.EventName == "audit_failed");
    }

    // Failures that go on are logged once, at the 30th in a row, and once more when the lock can be taken again.
    [Fact]
    public async Task LockThatKeepsFailingIsLoggedOnceAfterThirtyFailuresAndOnceWhenItWorks()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var log = new TestLog();
        var fail = 1;
        var failures = 0;
        FileStream Open(string path)
        {
            if (Volatile.Read(ref fail) == 1)
            {
                Interlocked.Increment(ref failures);
                throw new IOException("Input/output error");
            }

            return AuditLock.Open(path);
        }

        await using var writer = new AuditWriter(TestWriters.Options(_folder.Root, log: log, openLock: Open));
        writer.Start();
        await WaitForAsync(() => Volatile.Read(ref failures) >= 35);

        Assert.Equal(AuditWriterStatus.WaitingForLock, writer.State.Status);
        Assert.Equal(
            $"cannot open the lock file {_folder.LockPath}: Input/output error; trying again (AUD-13)",
            writer.State.Reason);
        var logged = Assert.Single(log.Records);
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Equal("audit_lock_failed", logged.EventName);
        Assert.StartsWith(
            $"cannot open the lock file {_folder.LockPath} (30 failures in a row, the last: Input/output error); still "
                + "not ready, trying again every ",
            logged.Message,
            StringComparison.Ordinal);

        Volatile.Write(ref fail, 0);
        var state = await writer.Started.WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(_folder.Root)));
        Assert.Equal("audit_lock_failed,audit_lock_recovered", Joined(log.Records.Select(record => record.EventName!)));
        var recovered = log.Records[^1];
        Assert.Equal(LogLevel.Information, recovered.Level);
        Assert.Equal(
            $"the audit folder {_folder.Root} and its lock file can be used again, after {Volatile.Read(ref failures)} "
                + "failures in a row (AUD-13)",
            recovered.Message);
    }

    // The audit folder cannot be created yet (here a file stands where a folder on its path should be, as a mount that
    // is not there yet would leave it): the writer waits, trying again every second, and starts once it can be.
    [Fact]
    public async Task FolderThatCannotBeCreatedYetKeepsTheWriterWaiting()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var blocker = _folder.PathOf("mount");
        File.WriteAllText(blocker, string.Empty);
        var auditFolder = Path.Combine(blocker, "audit");
        await using var writer = new AuditWriter(TestWriters.Options(auditFolder));
        writer.Start();
        await WaitForAsync(() => writer.State.Status == AuditWriterStatus.WaitingForLock);

        Assert.StartsWith(
            $"cannot create the audit folder {auditFolder}: ", writer.State.Reason, StringComparison.Ordinal);
        Assert.False(writer.Started.IsCompleted);
        await Task.Delay(_stillWaiting, cancellationToken);
        Assert.Equal(AuditWriterStatus.WaitingForLock, writer.State.Status);

        File.Delete(blocker);
        var state = await writer.Started.WaitAsync(TestWriters.Timeout, cancellationToken);

        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.Equal(
            "chain_start,gateway_start", Types(ReadChain(Path.Combine(auditFolder, "audit-000001.jsonl"))));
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

    private bool LockIsFree()
    {
        try
        {
            using var lockFile = AuditLock.Open(_folder.LockPath);
            return true;
        }
        catch (IOException ex) when (AuditLock.IsHeldElsewhere(ex))
        {
            return false;
        }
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
