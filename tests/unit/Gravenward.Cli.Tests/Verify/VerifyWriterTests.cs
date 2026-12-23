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

    private static Task<AuditAppendResult> Append(AuditWriter writer, string decision) =>
        writer.AppendAsync(new JsonObject { ["type"] = "decision", ["decision"] = decision }, TestContext.Current.CancellationToken).AsTask();

    private static Task<AuditAppendResult> AppendDeny(AuditWriter writer) =>
        writer.AppendDroppableAsync(new JsonObject { ["type"] = "decision", ["decision"] = "deny" }, TestContext.Current.CancellationToken).AsTask();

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

        public override long Length => throw new NotSupportedException();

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
