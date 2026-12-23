using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-9 and proposal 6. A write, sync, rotation or folder check that fails makes the writer faulted: not ready, and
// every append fails at once. Each retry closes the log file, recovers the folder as a start does (AUD-12) and reopens
// it; once one succeeds the writer is ready again. A problem in the folder itself fails it for good. The retry and the
// check run every 5 s; the tests use shorter times.
public sealed class AuditFaultTests : IDisposable
{
    private static readonly TimeSpan _shortRetry = TimeSpan.FromMilliseconds(200);

    private readonly TestAuditFolder _folder = new();
    private readonly TestLog _operatingLog = new();
    private ControlledStream? _log;
    private volatile bool _cannotOpen;
    private volatile bool _notWritable;

    public void Dispose()
    {
        // The writer owns and closes the log stream; a second Dispose does nothing.
        _log?.Dispose();
        _folder.Dispose();
        _operatingLog.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task WriteFailureIsRetriedAndTheWriterIsReadyAgain()
    {
        await using var writer = await StartAsync(retryInterval: TimeSpan.FromSeconds(1));
        var faultedLog = _log!;
        faultedLog.Fault = new IOException("No space left on device");

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.False(writer.State.IsReady);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "refused"));

        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.True(faultedLog.IsDisposed);
        Assert.Equal(2, (await AppendAsync(writer, "after")).Seq);
        Assert.Equal("chain_start,gateway_start,after", Types(ReadChain(_folder.FirstLogPath)));
        Assert.Equal(
            $"gravenward: audit: not ready: cannot write to {_folder.FirstLogPath}: No space left on device; trying again every 1 s (AUD-9)"
                + "|gravenward: audit: ready again: the audit folder is writable and the chain is open (AUD-9)",
            string.Join("|", _operatingLog.Lines));
    }

    // AUD-12 within a run: the retry moves the part of a line that the failed write left, as a start would.
    [Fact]
    public async Task WriteThatFailsPartWayIsRecoveredByTheRetry()
    {
        await using var writer = await StartAsync();
        _log!.FailPartWay(40, new IOException("No space left on device"));

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));

        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
        var partial = _folder.ReadBytes("audit-000001.jsonl.partial");
        Assert.Equal(40, partial.Length);
        Assert.StartsWith("{\"hash\":\"", Encoding.UTF8.GetString(partial), StringComparison.Ordinal);
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,chain_recovered,after", Types(entries));
        Assert.Equal(40L, Number(entries[2], "partial_bytes"));
    }

    // Nothing in hand is left waiting: the entry being written and those queued behind it are all answered.
    [Fact]
    public async Task EntriesQueuedBehindAFailedWriteAreAnsweredAsFailed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = await StartAsync(retryInterval: TimeSpan.FromSeconds(30));
        var log = _log!;

        log.Hold();
        var first = AppendAsync(writer, "first");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);
        Task<AuditAppendResult>[] queued = [AppendAsync(writer, "second"), AppendAsync(writer, "third")];
        log.Fault = new IOException("Input/output error");
        log.Release();

        foreach (var pending in queued.Prepend(first))
        {
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
                await pending.WaitAsync(TestWriters.Timeout, cancellationToken));
        }

        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
    }

    // A good folder check alone does not end a fault: only a retry that reopens the chain does, and each retry that fails
    // keeps the writer faulted. The log says so once per new reason.
    [Fact]
    public async Task FaultLastsUntilARetrySucceeds()
    {
        await using var writer = await StartAsync(retryInterval: TimeSpan.FromMilliseconds(50));
        _cannotOpen = true;
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));

        await Task.Delay(500, TestContext.Current.CancellationToken);
        Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        Assert.Equal($"cannot open the audit chain in {_folder.Root}: Input/output error", writer.State.Reason);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "refused"));
        Assert.Equal(
            $"gravenward: audit: not ready: cannot write to {_folder.FirstLogPath}: No space left on device; trying again every 0.05 s (AUD-9)"
                + $"|gravenward: audit: still not ready: cannot open the audit chain in {_folder.Root}: Input/output error",
            string.Join("|", _operatingLog.Lines));

        _cannotOpen = false;
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.True((await AppendAsync(writer, "after")).IsWritten);
    }

    // OPS-2: a folder check that fails faults a writer that is not writing, and it is ready again once the folder is.
    [Fact]
    public async Task FailedFolderCheckFaultsTheWriterUntilTheFolderIsWritable()
    {
        await using var writer = await StartAsync(writeCheckInterval: TimeSpan.FromMilliseconds(50));
        _notWritable = true;

        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
        Assert.Equal($"the audit folder {_folder.Root} is not writable: Access to the path is denied.", writer.State.Reason);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "refused"));

        _notWritable = false;
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(2, (await AppendAsync(writer, "after")).Seq);
    }

    // AUD-9 with a real read-only folder: the open log file could still be written, but the folder check fails, and
    // passes again once the folder is writable. Nothing is left behind by the checks.
    [Fact]
    public async Task ReadOnlyFolderFaultsTheWriterUntilItIsWritableAgain()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes");
        }
        else
        {
            await ReadOnlyFolderCoreAsync();
        }
    }

    // A changed entry found by a retry is a problem in the folder, not a crash: the writer fails for good.
    [Fact]
    public async Task ChangedLastLineFoundByARetryFailsTheWriterForGood()
    {
        await using var writer = await StartAsync(retryInterval: TimeSpan.FromSeconds(1));
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));
        await Task.Delay(200, TestContext.Current.CancellationToken);
        var text = Encoding.UTF8.GetString(_folder.ReadBytes("audit-000001.jsonl"))
            .Replace("\"commit\":\"", "\"commit\":\"x", StringComparison.Ordinal);
        _folder.WriteBytes("audit-000001.jsonl", Encoding.UTF8.GetBytes(text));

        await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Failed, () => $"{writer.State}");
        Assert.Contains("is not a valid entry (HashMismatch)", writer.State.Reason, StringComparison.Ordinal);
        await Task.Delay(1500, TestContext.Current.CancellationToken);
        Assert.Equal(AuditWriterStatus.Failed, writer.State.Status);
    }

    // A first start whose write fails part way is retried as a start: the part of chain_start is moved and the first
    // start finished, with gateway_start written once.
    [Fact]
    public async Task FirstStartThatFailsPartWayIsFinishedByTheRetry()
    {
        var opens = 0;
        Stream OpenLog(string path)
        {
            var stream = new ControlledStream(path);
            if (Interlocked.Increment(ref opens) == 1)
            {
                stream.FailPartWay(30, new IOException("No space left on device"));
            }

            _log = stream;
            return stream;
        }

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, log: _operatingLog, openLog: OpenLog, retryInterval: _shortRetry),
            AuditWriterStatus.Faulted);

        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(30, _folder.ReadBytes("audit-000001.jsonl.partial").Length);
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,chain_recovered,gateway_start", Types(entries));
        Assert.Equal(Text(entries[0], "instance_id"), _folder.ReadText("instance_id").TrimEnd('\n'));
        Assert.Contains(_operatingLog.Lines, line => line.Contains("finishing a first start that was interrupted", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DisposeWhileFaultedStopsAtOnce()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await StartAsync(retryInterval: TimeSpan.FromMinutes(1));
        _log!.Fault = new IOException("No space left on device");
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "lost"));

        await writer.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);

        Assert.Equal(AuditWriterStatus.Stopped, writer.State.Status);
        await using var released = AuditLock.Open(_folder.LockPath);
    }

    // QA note for T12: a write that hangs does not hold up the stop for ever. The files are closed once it ends.
    [Fact]
    public async Task DisposeStopsWaitingForAWriteThatHangs()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            log: _operatingLog,
            openLog: path => _log = new ControlledStream(path),
            stopTimeout: TimeSpan.FromMilliseconds(300)));
        var log = _log!;
        log.Hold();
        var hung = AppendAsync(writer, "hung");
        await log.WriteWaiting.WaitAsync(TestWriters.Timeout, cancellationToken);

        await writer.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);

        Assert.Equal(
            $"gravenward: audit: stopped waiting for the audit writer after 0.3 s: a write to {_folder.FirstLogPath} has not ended; the files are closed if it does",
            Assert.Single(_operatingLog.Lines));
        Assert.False(log.IsDisposed);

        log.Release();
        Assert.True((await hung.WaitAsync(TestWriters.Timeout, cancellationToken)).IsWritten);
        await TestWriters.WaitForAsync(() => log.IsDisposed, () => "the log file is still open");
        await TestWriters.WaitForAsync(LockIsFree, () => "the lock is still held");
        Assert.Equal("chain_start,gateway_start,hung", Types(ReadChain(_folder.FirstLogPath)));
    }

    [UnsupportedOSPlatform("windows")]
    private async Task ReadOnlyFolderCoreAsync()
    {
        const UnixFileMode readOnly = UnixFileMode.UserRead | UnixFileMode.UserExecute;
        const UnixFileMode writable = readOnly | UnixFileMode.UserWrite;
        var folder = new DirectoryInfo(_folder.Root);
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            log: _operatingLog,
            retryInterval: TimeSpan.FromMilliseconds(100),
            writeCheckInterval: TimeSpan.FromMilliseconds(100)));
        try
        {
            folder.UnixFileMode = readOnly;
            if (CanCreateFile(_folder.Root))
            {
                Assert.Skip("This user can write to a read-only folder (root).");
            }

            await TestWriters.WaitForAsync(() => writer.State.Status == AuditWriterStatus.Faulted, () => $"{writer.State}");
            Assert.StartsWith($"the audit folder {_folder.Root} is not writable: ", writer.State.Reason, StringComparison.Ordinal);
            Assert.False(writer.State.IsReady);
            Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), await AppendAsync(writer, "refused"));

            // Retries keep failing while the folder is read-only.
            await Task.Delay(300, TestContext.Current.CancellationToken);
            Assert.Equal(AuditWriterStatus.Faulted, writer.State.Status);
        }
        finally
        {
            folder.UnixFileMode = writable;
        }

        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        Assert.Equal(2, (await AppendAsync(writer, "after")).Seq);
        Assert.Equal("chain_start,gateway_start,after", Types(ReadChain(_folder.FirstLogPath)));
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    private static bool CanCreateFile(string folder)
    {
        try
        {
            File.WriteAllText(Path.Combine(folder, "probe"), string.Empty);
            File.Delete(Path.Combine(folder, "probe"));
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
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

    // A writer whose log stream the test controls, whose reopening can be made to fail, and whose folder check can be
    // made to fail.
    private Task<AuditWriter> StartAsync(TimeSpan? retryInterval = null, TimeSpan? writeCheckInterval = null) =>
        TestWriters.StartAsync(TestWriters.Options(
            _folder.Root,
            log: _operatingLog,
            openLog: path =>
            {
                if (_cannotOpen)
                {
                    throw new IOException("Input/output error");
                }

                var stream = new ControlledStream(path);
                _log = stream;
                return stream;
            },
            retryInterval: retryInterval ?? _shortRetry,
            writeCheckInterval: writeCheckInterval,
            checkWritable: folder =>
            {
                if (_notWritable)
                {
                    throw new UnauthorizedAccessException("Access to the path is denied.");
                }

                AuditFolder.CheckWritable(folder);
            }));

    private static Task<AuditAppendResult> AppendAsync(AuditWriter writer, string type) =>
        writer.AppendAsync(new JsonObject { ["type"] = type }, TestContext.Current.CancellationToken).AsTask();
}
