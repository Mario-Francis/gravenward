using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T11: the first start and every restart (AUD-5, AUD-6), and the fields the writer adds (section 7.2, AUD-14).
public sealed class AuditWriterStartTests : IDisposable
{
    private const string _unfinishedInstanceId = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task EmptyFolderStartsANewChain()
    {
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root));

        Assert.Equal(AuditWriterStatus.Ready, writer.State.Status);

        // The owner record is there while the writer runs (section 7.5); a clean stop removes it.
        Assert.Equal("audit-000001.jsonl,gravenward.lock,gravenward.owner,instance_id", Joined(_folder.FileNames()));

        var instanceId = _folder.ReadText("instance_id");
        Assert.Matches("\\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n\\z", instanceId);

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal(2, entries.Count);

        var chainStart = entries[0];
        Assert.Equal("hash,instance_id,prev_hash,seq,ts,type,v", Joined(Names(chainStart)));
        Assert.Equal("chain_start", Text(chainStart, "type"));
        Assert.Equal(0L, Number(chainStart, "seq"));
        Assert.Equal(EntryHash.ZeroHash, Text(chainStart, "prev_hash"));
        Assert.Equal(instanceId.TrimEnd('\n'), Text(chainStart, "instance_id"));

        var gatewayStart = entries[1];
        Assert.Equal("build_date,commit,hash,instance_id,policy_hash,prev_hash,seq,ts,type,v,version", Joined(Names(gatewayStart)));
        Assert.Equal("gateway_start", Text(gatewayStart, "type"));
        Assert.Equal(1L, Number(gatewayStart, "seq"));
        Assert.Equal(TestWriters.Version, Text(gatewayStart, "version"));
        Assert.Equal(TestWriters.Commit, Text(gatewayStart, "commit"));
        Assert.Equal(TestWriters.BuildDate, Text(gatewayStart, "build_date"));
        Assert.Equal(TestWriters.PolicyHash, Text(gatewayStart, "policy_hash"));
    }

    [Fact]
    public async Task MissingFolderIsCreated()
    {
        var folder = _folder.PathOf(Path.Combine("not", "there", "yet"));

        await using var writer = await TestWriters.StartAsync(TestWriters.Options(folder));

        Assert.Equal(Path.GetFullPath(folder), writer.Folder);
        Assert.Equal(2, ReadChain(Path.Combine(folder, "audit-000001.jsonl")).Count);
    }

    [Fact]
    public async Task RestartContinuesTheChainAndWritesOnlyGatewayStart()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using (var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root)))
        {
            for (var i = 0; i < 3; i++)
            {
                Assert.True((await first.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)).IsWritten);
            }
        }

        var instanceId = _folder.ReadText("instance_id");
        await using (var second = await TestWriters.StartAsync(TestWriters.Options(_folder.Root)))
        {
            var result = await second.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);
            Assert.Equal(AuditAppendResult.Written(6, result.Hash!), result);
        }

        Assert.Equal(instanceId, _folder.ReadText("instance_id"));
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,test,test,gateway_start,test", Types(entries));
        Assert.Equal(5L, Number(entries[5], "seq"));
        Assert.Equal(Text(entries[4], "hash"), Text(entries[5], "prev_hash"));
    }

    // Section 7.5, unfinished first start: a first start stopped after it wrote instance_id and before chain_start.
    [Fact]
    public async Task InstanceIdWithNoLogFileFinishesTheFirstStartWithTheSameInstanceId()
    {
        _folder.WriteText("instance_id", _unfinishedInstanceId + "\n");

        await FinishesTheFirstStartAsync();
    }

    [Fact]
    public async Task InstanceIdWithAnEmptyFirstLogFileFinishesTheFirstStartWithTheSameInstanceId()
    {
        _folder.WriteText("instance_id", _unfinishedInstanceId + "\n");
        _folder.WriteBytes("audit-000001.jsonl", []);

        await FinishesTheFirstStartAsync();
    }

    // Section 7.5: the folder inspection found an empty first log file, but the file opened for chain_start holds bytes
    // (an SMB client can answer a length it has cached, and the inspection reads the length by name): chain_start never
    // goes after them. The writer faults, and the retry reads the folder again, here a partly written line, which it
    // moves aside before it finishes the first start (AUD-12).
    [Fact]
    public async Task FirstLogFileThatHoldsBytesOnceOpenedGetsNoChainStartAfterThem()
    {
        _folder.WriteText("instance_id", _unfinishedInstanceId + "\n");
        _folder.WriteBytes("audit-000001.jsonl", []);
        var partial = "{\"type\":\"cut"u8.ToArray();
        var opens = 0;
        Stream OpenLog(string path)
        {
            // Bytes that the inspection did not see.
            if (Interlocked.Increment(ref opens) == 1)
            {
                _folder.AppendBytes("audit-000001.jsonl", partial);
            }

            return new ControlledStream(path);
        }

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, openLog: OpenLog, retryInterval: TimeSpan.FromMilliseconds(200)),
            AuditWriterStatus.Faulted);

        var faulted = await writer.Started;
        Assert.Equal(
            $"{_folder.FirstLogPath} holds {partial.Length} bytes now, though the folder held no entry when it was "
                + "read: not starting a new chain there; the folder is read again at the retry (section 7.5)",
            faulted.Reason);
        await TestWriters.WaitForAsync(() => writer.State.IsReady, () => $"{writer.State}");
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,chain_recovered,gateway_start", Types(entries));
        Assert.Equal("partial_line", Text(entries[1], "reason"));
        Assert.Equal(_unfinishedInstanceId, Text(entries[0], "instance_id"));
        Assert.Equal(partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
    }

    // QA (section 7.5): a first log file that is not there yet is created on its own and the folder forced to disk before
    // the file is opened for entries, as a rotation creates the next one, so the file is there after a power loss. In
    // an empty folder instance_id is created, and the folder synced, first. Before either, the owner record is created
    // and the folder synced (AUD-13); the stop removes the record without a sync.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MissingFirstLogFileIsCreatedAndTheFolderSyncedBeforeItIsOpened(bool unfinishedFirstStart)
    {
        if (unfinishedFirstStart)
        {
            _folder.WriteText("instance_id", _unfinishedInstanceId + "\n");
        }

        var steps = new List<string>();
        void Step(string step)
        {
            lock (steps)
            {
                steps.Add(step);
            }
        }

        var options = TestWriters.Options(
            _folder.Root,
            openLog: path =>
            {
                Step($"open {Path.GetFileName(path)} {(File.Exists(path) ? new FileInfo(path).Length : -1)}");
                return new ControlledStream(path);
            },
            syncFolder: folder =>
            {
                Step($"sync {(folder == _folder.Root ? "folder" : folder)}: {Joined(_folder.FileNames())}");
                return null;
            });
        await using (await TestWriters.StartAsync(options))
        {
        }

        var createLog = "sync folder: audit-000001.jsonl,gravenward.lock,gravenward.owner,instance_id"
            + "|open audit-000001.jsonl 0";
        string[] taken;
        lock (steps)
        {
            taken = [.. steps];
        }

        Assert.Equal(
            unfinishedFirstStart
                ? "sync folder: gravenward.lock,gravenward.owner,instance_id|" + createLog
                : "sync folder: gravenward.lock,gravenward.owner"
                    + "|sync folder: gravenward.lock,gravenward.owner,instance_id|" + createLog,
            string.Join("|", taken));
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AllowHttpIssuersIsRecordedOnlyWhenTrue(bool allowHttpIssuers)
    {
        await using (await TestWriters.StartAsync(TestWriters.Options(_folder.Root, allowHttpIssuers: allowHttpIssuers)))
        {
        }

        var gatewayStart = ReadChain(_folder.FirstLogPath)[1];
        if (allowHttpIssuers)
        {
            Assert.True(gatewayStart["allow_http_issuers"]!.GetValue<bool>());
        }
        else
        {
            // Never written as false or null: a field with no value is left out (section 7.3).
            Assert.False(gatewayStart.ContainsKey("allow_http_issuers"));
        }
    }

    [Fact]
    public async Task TimestampsAreTheClockInUtcWithMilliseconds()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var time = new ManualTime { Now = new DateTimeOffset(2026, 12, 20, 19, 4, 11, 512, TimeSpan.FromHours(1)) };
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, time));
        var readsAtStart = time.Reads;

        time.Now = new DateTimeOffset(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);
        await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);
        time.Now = new DateTimeOffset(2027, 1, 2, 3, 4, 5, 9, TimeSpan.FromHours(-5));
        await writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken);

        var timestamps = ReadChain(_folder.FirstLogPath).Select(entry => Text(entry, "ts"));
        Assert.Equal(
            "2026-12-20T18:04:11.512Z,2026-12-20T18:04:11.512Z,2027-01-02T03:04:05.000Z,2027-01-02T08:04:05.009Z",
            Joined(timestamps));
        Assert.Equal(2, time.Reads - readsAtStart);
    }

    // Only DisposeAsync stops the writer: a cancellation from anywhere else while starting fails it.
    [Fact]
    public async Task OperationCanceledWhileStartingFailsTheWriter()
    {
        var time = new ManualTime();
        time.FailAfter(0, new OperationCanceledException());

        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, time), AuditWriterStatus.Failed);

        Assert.Equal("the audit writer stopped on an unexpected OperationCanceledException", writer.State.Reason);
        Assert.False(writer.State.IsReady);
        Assert.Equal(
            AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
            await writer.AppendAsync(new JsonObject { ["type"] = "test" }, TestContext.Current.CancellationToken));
        Assert.True(!File.Exists(_folder.FirstLogPath) || new FileInfo(_folder.FirstLogPath).Length == 0, "an entry was written");
    }

    [Fact]
    public async Task NewestLogFileIsChosenByNumber()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-000010.jsonl");

        // Older files and names that are not log files are ignored, even when their content is broken.
        _folder.WriteText("audit-000002.jsonl", "broken");
        _folder.WriteText("audit-000009.jsonl.partial", "broken");
        _folder.WriteText("audit-0000011.jsonl", "broken");
        _folder.WriteText("audit-00001x.jsonl", "broken");
        _folder.WriteText("audit-000000.jsonl", "broken");

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal("broken", _folder.ReadText("audit-000002.jsonl"));
        var entries = ReadChain(_folder.PathOf("audit-000010.jsonl"));
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(entries));
        Assert.False(File.Exists(_folder.FirstLogPath));
    }

    // Section 7.5: lower-numbered files may have been removed for retention, so a valid highest-numbered file alone is
    // continued; a missing file is the verify tool's to report.
    [Fact]
    public async Task ValidSecondLogFileAloneWithInstanceIdContinuesTheChain()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var instanceId = _folder.ReadText("instance_id");
        _folder.Move("audit-000001.jsonl", "audit-000002.jsonl");

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(instanceId, _folder.ReadText("instance_id"));
        Assert.Equal("audit-000002.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var entries = ReadChain(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(entries));
        Assert.Equal(2L, Number(entries[^1], "seq"));
    }

    // Owner-required (section 7.6): "Files ending in .partial are never read as logs." A .partial file and a .partial.2
    // beside the highest log file are neither continued nor changed, even when one is numbered above it and holds what
    // looks like a whole chain.
    [Fact]
    public async Task PartialFilesAreNotReadAsLogs()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-000002.jsonl");
        var lookalike = _folder.ReadBytes("audit-000002.jsonl");
        _folder.WriteBytes("audit-000003.jsonl.partial", lookalike);
        _folder.WriteText("audit-000003.jsonl.partial.2", "{\"hash\":\"0f8f");

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(
            "audit-000002.jsonl,audit-000003.jsonl.partial,audit-000003.jsonl.partial.2,gravenward.lock,instance_id",
            Joined(_folder.FileNames()));
        Assert.Equal(lookalike, _folder.ReadBytes("audit-000003.jsonl.partial"));
        Assert.Equal("{\"hash\":\"0f8f", _folder.ReadText("audit-000003.jsonl.partial.2"));
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.PathOf("audit-000002.jsonl"))));
        Assert.Equal(_folder.PathOf("audit-000002.jsonl"), Joined(AuditFolder.ListLogFiles(_folder.Root)));
    }

    // Owner-required (section 7.6): .gravenward-write-check is never reported as a log. The verify tool is T14, so this
    // tests the folder scan it is to share with the writer (AuditFolder.ListLogFiles), and that the writer's own check
    // uses that name: one left behind, as a crash between creating and removing it would leave it, is removed by the
    // next check and the chain goes on as usual.
    [Fact]
    public async Task WriteCheckFileIsNotReportedAsALog()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        Assert.Equal(".gravenward-write-check", AuditFolder.WriteCheckFileName);
        _folder.WriteText(".gravenward-write-check", "left behind");

        Assert.Equal(_folder.FirstLogPath, Joined(AuditFolder.ListLogFiles(_folder.Root)));

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    // The shared folder scan lists log files by number only: dot files, .partial copies and other names are left out.
    [Fact]
    public void FolderScanListsOnlyLogFilesInNumberOrder()
    {
        foreach (var name in new[]
        {
            "audit-000010.jsonl", "audit-000002.jsonl", "audit-000002.jsonl.partial", "audit-000002.jsonl.partial.2",
            ".audit-000003.jsonl", ".gravenward-write-check", "audit-000004.jsonl.tmp", "audit-0000005.jsonl", "instance_id",
        })
        {
            _folder.WriteText(name, "x");
        }

        Assert.Equal(
            Joined([_folder.PathOf("audit-000002.jsonl"), _folder.PathOf("audit-000010.jsonl")]),
            Joined(AuditFolder.ListLogFiles(_folder.Root)));
    }

    [Fact]
    public async Task LastLineIsFoundAcrossReadChunks()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using (var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root)))
        {
            // A last line far longer than one backward read.
            var big = new JsonObject { ["type"] = "test", ["text"] = new string('x', 20_000) };
            Assert.True((await first.AppendAsync(big, cancellationToken)).IsWritten);
        }

        await TestWriters.RunOnceAsync(_folder.Root);

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,gateway_start", Types(entries));
    }

    [Fact]
    public void LogFileNamesHaveSixDigits()
    {
        Assert.Equal("audit-000001.jsonl", AuditFolder.LogFileName(1));
        Assert.Equal("audit-999999.jsonl", AuditFolder.LogFileName(999_999));
        Assert.Throws<ArgumentOutOfRangeException>(() => AuditFolder.LogFileName(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => AuditFolder.LogFileName(1_000_000));

        Assert.True(AuditFolder.TryParseLogFileName("audit-000042.jsonl", out var number));
        Assert.Equal(42, number);
        foreach (var name in new[]
        {
            "audit-000000.jsonl", "audit-42.jsonl", "audit-0000042.jsonl", "audit-00004x.jsonl", "Audit-000042.jsonl",
            "audit-000042.json", "audit-000042.jsonl.partial",
        })
        {
            Assert.False(AuditFolder.TryParseLogFileName(name, out _), name);
        }
    }

    private static IEnumerable<string> Names(JsonObject entry) => entry.Select(member => member.Key).Order(StringComparer.Ordinal);

    // The start keeps instance_id, writes chain_start at seq 0 and then gateway_start, and logs one warning; the next
    // start is an ordinary restart with no warning.
    private async Task FinishesTheFirstStartAsync()
    {
        using (var log = new TestLog())
        {
            await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
            {
                Assert.True(writer.State.IsReady);
            }

            var record = Assert.Single(log.Records);
            Assert.Equal(LogLevel.Warning, record.Level);
            var warning = record.Message;
            Assert.Contains(_folder.InstanceIdPath, warning, StringComparison.Ordinal);
            Assert.Contains("finishing a first start that was interrupted, with the same instance_id", warning, StringComparison.Ordinal);
        }

        Assert.Equal(_unfinishedInstanceId + "\n", _folder.ReadText("instance_id"));
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start", Types(entries));
        Assert.Equal(0L, Number(entries[0], "seq"));
        Assert.Equal(EntryHash.ZeroHash, Text(entries[0], "prev_hash"));
        Assert.Equal(_unfinishedInstanceId, Text(entries[0], "instance_id"));
        Assert.Equal(_unfinishedInstanceId, Text(entries[1], "instance_id"));

        using (var log = new TestLog())
        {
            await using (await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
            {
            }

            Assert.Empty(log.Lines);
        }

        Assert.Equal("chain_start,gateway_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }
}
