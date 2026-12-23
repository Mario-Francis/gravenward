using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-7. Before an entry would take a file that holds an entry past the rotation size, the writer forces the file
// to disk, closes it, and starts the next-numbered file with file_rotated, which links to the old file's last entry. The
// sizes here are tiny, through the writer's byte seam; a start writes about 730 bytes and a test entry about 270.
public sealed class AuditRotationTests : IDisposable
{
    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task ForcedRotationLinksEveryFileToTheOneBefore()
    {
        const long rotateBytes = 1500;
        var cancellationToken = TestContext.Current.CancellationToken;
        using var log = new TestLog();
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log, rotateBytes: rotateBytes)))
        {
            for (var i = 0; i < 20; i++)
            {
                var result = await writer.AppendAsync(new JsonObject { ["type"] = "test", ["n"] = i }, cancellationToken);
                Assert.True(result.IsWritten, $"entry {i}: {result.Status}");
            }
        }

        var files = LogFiles(_folder.Root);
        Assert.True(files.Count >= 3, $"{files.Count} log files");

        // ReadFolderChain checks every link, and that each file after the first begins with file_rotated naming the
        // file before it and that file's last hash.
        var entries = ReadFolderChain(_folder.Root);
        Assert.Equal(2 + 20 + (files.Count - 1), entries.Count);
        Assert.Equal(20, entries.Count(entry => Text(entry, "type") == "test"));
        Assert.Equal(files.Count - 1, entries.Count(entry => Text(entry, "type") == "file_rotated"));
        foreach (var path in files)
        {
            var fileEntries = ReadEntries(path);
            var length = new FileInfo(path).Length;
            Assert.True(
                length <= rotateBytes || (fileEntries.Count == 2 && Text(fileEntries[0], "type") == "file_rotated"),
                $"{Path.GetFileName(path)} is {length} bytes");
        }

        Assert.Equal(files.Count - 1, log.Lines.Count(line => line.EndsWith("reached the rotation size (AUD-7)", StringComparison.Ordinal)));
        Assert.Equal(
            $"gravenward: audit: started {files[1]}: audit-000001.jsonl reached the rotation size (AUD-7)",
            log.Lines[0]);

        // A restart continues in the highest file, rotating from there if gateway_start does not fit.
        await TestWriters.RunOnceAsync(_folder.Root, rotateBytes);
        var restarted = ReadFolderChain(_folder.Root);
        Assert.Equal("gateway_start", Text(restarted[^1], "type"));
        Assert.True(LogFiles(_folder.Root).Count - files.Count is 0 or 1);
    }

    // The fresh file's first entry after file_rotated always goes in, so an entry larger than the rotation size has a
    // file of its own, and the next entry starts another.
    [Fact]
    public async Task EntryLargerThanTheRotationSizeGoesIntoAFileOfItsOwn()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, rotateBytes: 1000)))
        {
            var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 2000) };
            Assert.Equal(3, (await writer.AppendAsync(big, cancellationToken)).Seq);
            Assert.Equal(5, (await writer.AppendAsync(new JsonObject { ["type"] = "small" }, cancellationToken)).Seq);
        }

        Assert.Equal("chain_start,gateway_start", Types(ReadEntries(_folder.FirstLogPath)));
        Assert.Equal("file_rotated,big", Types(ReadEntries(_folder.PathOf("audit-000002.jsonl"))));
        Assert.Equal("file_rotated,small", Types(ReadEntries(_folder.PathOf("audit-000003.jsonl"))));
        Assert.Equal(6, ReadFolderChain(_folder.Root).Count);
    }

    // AUD-10 and proposal 3: the old file is forced to disk and closed before the next one is opened.
    [Fact]
    public async Task RotationForcesTheOldFileToDiskAndClosesItFirst()
    {
        var streams = new List<ControlledStream>();
        var syncsBeforeNext = new List<int>();
        var closedBeforeNext = new List<bool>();
        Stream OpenLog(string path)
        {
            if (streams.Count > 0)
            {
                syncsBeforeNext.Add(streams[^1].SyncCount);
                closedBeforeNext.Add(streams[^1].IsDisposed);
            }

            var stream = new ControlledStream(path);
            streams.Add(stream);
            return stream;
        }

        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, openLog: OpenLog, rotateBytes: 1000)))
        {
            var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 500) };
            Assert.True((await writer.AppendAsync(big, TestContext.Current.CancellationToken)).IsWritten);
            Assert.Equal(2, streams.Count);

            // Once at the start, once at the rotation.
            Assert.Equal(2, Assert.Single(syncsBeforeNext));
            Assert.True(Assert.Single(closedBeforeNext));
        }

        // And the new file when the writer stops.
        Assert.True(streams[1].SyncCount >= 1);
        Assert.Equal("file_rotated,big", Types(ReadEntries(_folder.PathOf("audit-000002.jsonl"))));
    }

    // audit-999999.jsonl is the last name there can be: a rotation past it fails the writer for good.
    [Fact]
    public async Task RotationPastTheLastFileNumberFailsTheWriter()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-999999.jsonl");
        var before = _folder.ReadBytes("audit-999999.jsonl");

        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, rotateBytes: 100),
            AuditWriterStatus.Failed);

        Assert.Equal(
            $"{_folder.PathOf("audit-999999.jsonl")} has reached the rotation size and no log file can follow it (AUD-7)",
            writer.State.Reason);
        Assert.Equal(before, _folder.ReadBytes("audit-999999.jsonl"));
        Assert.Equal("audit-999999.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(10_240)]
    public async Task RotationSizeIsInMebibytes(int megabytes)
    {
        var options = TestWriters.Options(_folder.Root);
        await using var writer = new AuditWriter(new AuditWriterOptions
        {
            Folder = options.Folder,
            GatewayStart = options.GatewayStart,
            RotateMegabytes = megabytes,
        });

        Assert.Equal(megabytes * 1_048_576L, writer.RotateBytes);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(10_241)]
    public void RotationSizeOutsideOneTo10240MebibytesIsRefused(int megabytes)
    {
        var options = TestWriters.Options(_folder.Root);

        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditWriter(new AuditWriterOptions
        {
            Folder = options.Folder,
            GatewayStart = options.GatewayStart,
            RotateMegabytes = megabytes,
        }));
    }

    [Fact]
    public async Task DefaultRotationSizeIs100Mebibytes()
    {
        await using var writer = new AuditWriter(TestWriters.Options(_folder.Root));

        Assert.Equal(100 * 1_048_576L, writer.RotateBytes);
    }
}
