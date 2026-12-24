using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14 with the real writer (T11 to T13): chains it leaves after recovering a partly written line, after dropping denies,
// and after finishing an interrupted first start all verify with no problem and no warning.
public sealed class VerifyWriterTests : IDisposable
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    private readonly TempFolder _temp = new();
    private readonly string _folder;

    public VerifyWriterTests()
    {
        _folder = AuditFolderIn(_temp.Root);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    // AUD-12: the second start moves the partly written line to a .partial file and records it in chain_recovered.
    [Fact]
    public async Task ChainWithAPartlyWrittenLineMovedAsideVerifies()
    {
        await RunWriterAsync(1);
        File.AppendAllText(LogPath(_folder, 1), "{\"caller\":{\"sub\":\"someone\"},\"type\":\"dec");

        var before = VerifyAsJson(_folder);

        Assert.Equal(0, before.ExitCode);
        Assert.Equal("partial_last_line", Assert.Single(before.Warnings).GetProperty("type").GetString());

        await RunWriterAsync(1);
        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
        Assert.True(File.Exists(Path.Combine(_folder, "audit-000001.jsonl.partial")));
        var log = File.ReadAllText(LogPath(_folder, 1));
        Assert.Contains("\"partial_file\":\"audit-000001.jsonl.partial\"", log, StringComparison.Ordinal);
        Assert.Contains("\"reason\":\"partial_line\"", log, StringComparison.Ordinal);
    }

    // Section 7.7: denies past 90% of the queue are dropped and counted in one denies_dropped entry.
    [Fact]
    public async Task ChainWithDroppedDeniesVerifies()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        HeldLog? held = null;
        var writer = await StartAsync(new AuditWriterOptions
        {
            Folder = _folder,
            GatewayStart = GatewayStart(),
            QueueCapacity = 10,
            OpenLog = path => held = new HeldLog(path),
        });
        await using (writer)
        {
            var log = held!;
            log.Hold();
            var first = Append(writer, "allow");
            await log.WriteWaiting.WaitAsync(_timeout, cancellationToken);

            // 9 of 10 are queued; the next denies are dropped, and an allow still has room.
            var queued = Enumerable.Range(0, 9).Select(_ => AppendDeny(writer)).ToList();
            var dropped = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => AppendDeny(writer)));
            Assert.All(dropped, result => Assert.Equal(AuditAppendStatus.Dropped, result.Status));
            var allowed = Append(writer, "allow");
            log.Release();

            Assert.True((await first.WaitAsync(_timeout, cancellationToken)).IsWritten);
            Assert.All(await Task.WhenAll(queued).WaitAsync(_timeout, cancellationToken), result => Assert.True(result.IsWritten));
            Assert.True((await allowed.WaitAsync(_timeout, cancellationToken)).IsWritten);
            Assert.True((await writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken)).IsWritten);
        }

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
        Assert.Contains("\"count\":3,", File.ReadAllText(LogPath(_folder, 1)), StringComparison.Ordinal);
        Assert.Contains("\"type\":\"denies_dropped\"", File.ReadAllText(LogPath(_folder, 1)), StringComparison.Ordinal);
    }

    // Section 7.5: instance_id alone is an empty chain; the next start writes chain_start with the same instance_id.
    [Fact]
    public async Task FinishedFirstStartVerifies()
    {
        File.WriteAllText(Path.Combine(_folder, AuditFolder.InstanceIdFileName), TestChain.InstanceId + "\n");

        var empty = VerifyAsJson(_folder);

        Assert.Equal(0, empty.ExitCode);
        Assert.Equal(0, empty.Checked.GetProperty("files").GetInt32());

        await RunWriterAsync(1);
        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
        Assert.False(json.Root.TryGetProperty("note", out _));
        Assert.Equal(TestChain.InstanceId, json.Checked.GetProperty("instance_id").GetString());
        Assert.Equal(0, json.Checked.GetProperty("first_seq").GetInt64());
    }

    // Section 7.5, VER-3: the log files of the chain the writer wrote emptied out of the folder while it runs (deleted,
    // with or without instance_id), and the next opening of the chain, after a failed write or a failed fsync, starts
    // a new chain there. The new chain verifies on its own from chain_start: chain_start, the chain_recovered owed for
    // a failed fsync (without last_synced_seq, as no entry of the new chain was synced before it), gateway_start, and
    // nothing that names a seq or a hash of the chain that is gone. Anchors of that chain show the loss: as
    // hash_differs and missing_from_chain when the new chain kept the instance_id, and otherwise as another instance's
    // anchors, which --all-instances on the parent folder reports as log_missing.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task NewChainStartedAfterTheLogFilesAreGoneVerifiesFromChainStart(
        bool keepInstanceId, bool owedFsyncFailure)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var opens = 0;
        FaultingLog? log = null;
        var writer = await StartAsync(new AuditWriterOptions
        {
            Folder = _folder,
            GatewayStart = GatewayStart(),
            RetryInterval = TimeSpan.FromMilliseconds(50),
            OpenLog = path =>
            {
                Interlocked.Increment(ref opens);
                return log = new FaultingLog(path);
            },
        });
        string lostInstanceId;
        AuditSyncPoint startAnchor;
        AuditSyncPoint lastAnchor;
        string? unsyncedHash = null;
        await using (writer)
        {
            // The old chain: chain_start, gateway_start (synced at the start, as the startup anchor names it), then
            // decisions at seq 2 to 7, all forced to disk before the last anchor names seq 7.
            startAnchor = writer.LastSynced!;
            Assert.Equal(1L, startAnchor.Seq);
            lostInstanceId = startAnchor.InstanceId;
            for (var i = 0; i < 6; i++)
            {
                Assert.True((await writer.AppendAsync(Decision(i), cancellationToken)).IsWritten);
            }

            await WaitUntilAsync(() => writer.LastSynced?.Seq == 7, () => $"last synced: {writer.LastSynced}");
            lastAnchor = writer.LastSynced!;
            Assert.Equal(0L, lastAnchor.Generation);

            File.Delete(LogPath(_folder, 1));
            if (!keepInstanceId)
            {
                File.Delete(Path.Combine(_folder, AuditFolder.InstanceIdFileName));
            }

            if (owedFsyncFailure)
            {
                // Written to the file that is gone, and its fsync fails: a failure owed to the chain the writer opens
                // next.
                log!.SyncFault = new IOException("Input/output error");
                var unsynced = await writer.AppendAsync(Decision(6), cancellationToken);
                Assert.True(unsynced.IsWritten);
                Assert.Equal(8L, unsynced.Seq);
                unsyncedHash = unsynced.Hash;
            }
            else
            {
                log!.Fault = new IOException("No space left on device");
                var lost = await writer.AppendAsync(Decision(6), cancellationToken);
                Assert.Equal(AuditAppendStatus.Failed, lost.Status);
            }

            // The retry opens the new chain's log file, and is ready once the start entries are on disk.
            await WaitUntilAsync(
                () => Volatile.Read(ref opens) >= 2 && writer.State.IsReady,
                () => $"opens: {Volatile.Read(ref opens)}, state: {writer.State}");
            Assert.Equal(owedFsyncFailure ? 2L : 1L, writer.GatewayStartSeq);
            Assert.Equal(1L, writer.LastSynced!.Generation);
            Assert.True((await writer.AppendAsync(Decision(7), cancellationToken)).IsWritten);
            Assert.True((await writer.AppendAsync(Decision(8), cancellationToken)).IsWritten);
            var stop = new JsonObject { ["type"] = "gateway_stop" };
            Assert.True((await writer.AppendLastAsync(stop, cancellationToken)).IsWritten);
        }

        // The folder holds the new chain alone, in its own first file, of the instance its instance_id file names.
        Assert.Equal(LogPath(_folder, 1), Assert.Single(AuditFolder.ListLogFiles(_folder)));
        var text = File.ReadAllText(LogPath(_folder, 1));
        var entries = text.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => JsonNode.Parse(line)!.AsObject())
            .ToList();
        var types = string.Join(",", entries.Select(entry => (string?)entry["type"]));
        var startEntries = owedFsyncFailure ? "chain_start,chain_recovered,gateway_start" : "chain_start,gateway_start";
        Assert.Equal(startEntries + ",decision,decision,gateway_stop", types);
        if (owedFsyncFailure)
        {
            Assert.Equal("fsync_failed", (string?)entries[1][AuditFields.Reason]);
        }

        var instanceId = (string)entries[0][AuditFields.InstanceId]!;
        Assert.Equal(keepInstanceId, instanceId == lostInstanceId);
        Assert.Equal(instanceId + "\n", File.ReadAllText(Path.Combine(_folder, AuditFolder.InstanceIdFileName)));
        Assert.All(entries, entry =>
        {
            Assert.Equal(instanceId, (string?)entry[AuditFields.InstanceId]);
            Assert.False(entry.ContainsKey(AuditFields.LastSyncedSeq), entry.ToJsonString());
            Assert.NotEqual(AuditFields.AnchorEmitted, (string?)entry["type"]);
        });
        Assert.DoesNotContain(startAnchor.Hash, text, StringComparison.Ordinal);
        Assert.DoesNotContain(lastAnchor.Hash, text, StringComparison.Ordinal);
        if (unsyncedHash is not null)
        {
            Assert.DoesNotContain(unsyncedHash, text, StringComparison.Ordinal);
        }

        // VER-1 to VER-3: the chain verifies from chain_start, with no problem and no warning.
        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        Assert.False(json.HasProblem);
        Assert.Empty(json.Warnings);
        Assert.Equal(1, json.Checked.GetProperty("files").GetInt32());
        Assert.Equal(entries.Count, json.Checked.GetProperty("entries").GetInt32());
        Assert.Equal(0, json.Checked.GetProperty("first_seq").GetInt64());
        Assert.Equal(entries.Count - 1, json.Checked.GetProperty("last_seq").GetInt64());
        Assert.Equal(instanceId, json.Checked.GetProperty("instance_id").GetString());

        // The anchors of the chain that is gone, at its gateway_start (seq 1) and at seq 7, past the new chain's end.
        var anchors = WriteAnchors(
            _temp.Root,
            (lostInstanceId, startAnchor.Seq, startAnchor.Hash),
            (lostInstanceId, lastAnchor.Seq, lastAnchor.Hash));
        var anchored = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.False(anchored.HasProblem);
        Assert.Empty(anchored.Warnings);
        Assert.Equal(0, anchored.AnchorCount("matched"));
        if (keepInstanceId)
        {
            // The loss of the chain that is gone, while the new chain itself is intact.
            Assert.Equal(1, anchored.ExitCode);
            Assert.Equal("problem", anchored.Result);
            Assert.Equal(1, anchored.AnchorCount("hash_differs"));
            Assert.Equal(1, anchored.AnchorCount("missing_from_chain"));
            Assert.Equal(0, anchored.AnchorCount("other_instance"));
            var problems = anchored.Anchors.GetProperty("problems").EnumerateArray().ToList();
            Assert.Equal(2, problems.Count);
            Assert.Equal("hash_differs", problems[0].GetProperty("type").GetString());
            Assert.Equal(1, problems[0].GetProperty("seq").GetInt64());
            Assert.Equal("missing_from_chain", problems[1].GetProperty("type").GetString());
            Assert.Equal(7, problems[1].GetProperty("seq").GetInt64());
        }
        else
        {
            // Another instance's anchors, not checked here; the parent folder, checked with --all-instances, has no
            // folder for that instance.
            Assert.Equal(0, anchored.ExitCode);
            Assert.Equal("ok", anchored.Result);
            Assert.Equal(2, anchored.AnchorCount("other_instance"));
            Assert.Equal(0, anchored.Anchors.GetProperty("problem_count").GetInt32());
            var other = Assert.Single(anchored.Anchors.GetProperty("other_instances").EnumerateArray());
            Assert.Equal(lostInstanceId, other.GetProperty("instance_id").GetString(), ignoreCase: true);
            Assert.Equal(2, other.GetProperty("anchors").GetInt32());

            var all = VerifyAsJson(_temp.Root, "--all-instances", "--anchors", anchors);

            Assert.Equal(1, all.ExitCode);
            Assert.Equal("problem", all.Result);
            var instance = Assert.Single(all.Root.GetProperty("instances").EnumerateArray());
            Assert.Equal("ok", instance.GetProperty("result").GetString());
            var missing = Assert.Single(all.Anchors.GetProperty("problems").EnumerateArray());
            Assert.Equal("log_missing", missing.GetProperty("type").GetString());
            Assert.Equal(lostInstanceId, missing.GetProperty("instance_id").GetString(), ignoreCase: true);
            Assert.Equal(2, missing.GetProperty("anchors").GetInt32());
        }
    }

    private static AuditGatewayStart GatewayStart() =>
        new("1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", TestChain.PolicyHash, allowHttpIssuers: false);

    private static async Task<AuditWriter> StartAsync(AuditWriterOptions options)
    {
        var writer = new AuditWriter(options);
        try
        {
            writer.Start();
            var state = await writer.Started.WaitAsync(_timeout, TestContext.Current.CancellationToken);
            Assert.True(state.IsReady, state.Reason);
            return writer;
        }
        catch
        {
            await writer.DisposeAsync();
            throw;
        }
    }

    // One start of the writer on the folder, with that many decision entries, then a stop.
    private async Task RunWriterAsync(int decisions)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var writer = await StartAsync(new AuditWriterOptions { Folder = _folder, GatewayStart = GatewayStart() });
        await using (writer)
        {
            for (var i = 0; i < decisions; i++)
            {
                Assert.True((await writer.AppendAsync(new JsonObject { ["type"] = "decision", ["n"] = i }, cancellationToken)).IsWritten);
            }
        }
    }

    private static JsonObject Decision(int n) => new() { ["type"] = "decision", ["n"] = n };

    // Waits in real time for what the writer's own task does, on its own timers: never a fixed sleep.
    private static async Task WaitUntilAsync(Func<bool> done, Func<string> describe)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (!done())
        {
            Assert.True(DateTime.UtcNow < deadline, describe());
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }
    }

    private static Task<AuditAppendResult> Append(AuditWriter writer, string decision) =>
        writer.AppendAsync(new JsonObject { ["type"] = "decision", ["decision"] = decision }, TestContext.Current.CancellationToken).AsTask();

    private static Task<AuditAppendResult> AppendDeny(AuditWriter writer) =>
        writer.AppendDroppableAsync(new JsonObject { ["type"] = "decision", ["decision"] = "deny" }, TestContext.Current.CancellationToken).AsTask();

    // The log file, whose next write (Fault) or next forcing to disk (SyncFault) throws, as a full disk or a failed
    // fsync would. It can be deleted while open, as the log files of a running writer can.
    private sealed class FaultingLog : Stream, IFlushToDisk
    {
        private readonly FileStream _inner;
        private Exception? _fault;
        private Exception? _syncFault;

        public FaultingLog(string path)
        {
            _inner = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Append,
                Access = FileAccess.Write,
                Share = FileShare.Read | FileShare.Delete,
                BufferSize = 0,
            });
        }

        public Exception? Fault
        {
            get => Volatile.Read(ref _fault);
            set => Volatile.Write(ref _fault, value);
        }

        public Exception? SyncFault
        {
            get => Volatile.Read(ref _syncFault);
            set => Volatile.Write(ref _syncFault, value);
        }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => _inner.Length;

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void FlushToDisk()
        {
            if (Interlocked.Exchange(ref _syncFault, null) is { } fault)
            {
                throw fault;
            }

            _inner.Flush(flushToDisk: true);
        }

        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ThrowIfFaulted();
            await _inner.WriteAsync(buffer, cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            ThrowIfFaulted();
            _inner.Write(buffer, offset, count);
        }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private void ThrowIfFaulted()
        {
            if (Interlocked.Exchange(ref _fault, null) is { } fault)
            {
                throw fault;
            }
        }
    }

    // The log file, with writes kept waiting between Hold and Release, so that the writer's queue fills.
    private sealed class HeldLog : Stream, IFlushToDisk
    {
        private readonly FileStream _inner;
        private readonly Lock _gate = new();
        private TaskCompletionSource _open = Completed();
        private TaskCompletionSource _waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public HeldLog(string path)
        {
            _inner = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Append,
                Access = FileAccess.Write,
                Share = FileShare.Read,
                BufferSize = 0,
            });
        }

        /// <summary>Completes when a write is waiting after <see cref="Hold"/>.</summary>
        public Task WriteWaiting
        {
            get
            {
                lock (_gate)
                {
                    return _waiting.Task;
                }
            }
        }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => _inner.Length;

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void Hold()
        {
            lock (_gate)
            {
                _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }

        public void Release()
        {
            lock (_gate)
            {
                _open.TrySetResult();
            }
        }

        public void FlushToDisk() => _inner.Flush(flushToDisk: true);

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Task open;
            lock (_gate)
            {
                open = _open.Task;
                _waiting.TrySetResult();
            }

            await open.WaitAsync(cancellationToken);
            await _inner.WriteAsync(buffer, cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private static TaskCompletionSource Completed()
        {
            var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            open.SetResult();
            return open;
        }
    }
}
