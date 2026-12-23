using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-12 and sections 7.5 and 7.6. A start after a crash continues from the last complete entry: a partly written
// last line is moved to a .partial file and recorded by chain_recovered, and an empty highest file goes on from the file
// numbered one lower, recovered first if needed, with file_rotated. Whole lines are never changed (AUD-2), and the moved
// bytes are never logged (AUD-11). The cases that stay not ready are in AuditWriterFolderTests.
public sealed class AuditRecoveryTests : IDisposable
{
    private const string _instanceId = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

    // Part of an entry, as a crash part way through a write leaves it; "secret" must never reach a log.
    private static readonly byte[] _partial = Encoding.UTF8.GetBytes("{\"caller\":{\"sub\":\"secret-subject\"},\"type\":\"te");

    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task CutLastLineIsMovedToAPartialFileAndRecorded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using (var first = await TestWriters.StartAsync(TestWriters.Options(_folder.Root)))
        {
            for (var i = 0; i < 2; i++)
            {
                Assert.True((await first.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken)).IsWritten);
            }
        }

        var wholeLines = _folder.ReadBytes("audit-000001.jsonl");
        _folder.AppendBytes("audit-000001.jsonl", _partial);

        using var log = new TestLog();
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
        {
            Assert.True((await writer.AppendAsync(new JsonObject { ["type"] = "after" }, cancellationToken)).IsWritten);
        }

        Assert.Equal(_partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
        Assert.Equal(wholeLines, _folder.ReadBytes("audit-000001.jsonl")[..wholeLines.Length]);
        Assert.Equal("audit-000001.jsonl,audit-000001.jsonl.partial,gravenward.lock,instance_id", Joined(_folder.FileNames()));

        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,gateway_start,test,test,chain_recovered,gateway_start,after", Types(entries));
        var recovered = entries[4];
        Assert.Equal("hash,instance_id,partial_bytes,partial_file,prev_hash,reason,seq,ts,type,v", Joined(Names(recovered)));
        Assert.Equal("partial_line", Text(recovered, "reason"));
        Assert.Equal("audit-000001.jsonl.partial", Text(recovered, "partial_file"));
        Assert.Equal(_partial.Length, Number(recovered, "partial_bytes"));

        // The operating log names the files and counts the bytes; neither it nor the chain holds them (AUD-11).
        var line = Assert.Single(log.Lines);
        Assert.Equal(
            $"gravenward: audit: moved a partly written last line of {_folder.FirstLogPath} ({_partial.Length} bytes) to audit-000001.jsonl.partial (AUD-12)",
            line);
        Assert.DoesNotContain("secret", Encoding.UTF8.GetString(_folder.ReadBytes("audit-000001.jsonl")), StringComparison.Ordinal);

        // The .partial file is not a log file: the next start continues as usual and moves nothing.
        await TestWriters.RunOnceAsync(_folder.Root);
        Assert.Equal("chain_recovered,gateway_start,after,gateway_start", Types(ReadChain(_folder.FirstLogPath).Skip(4)));
        Assert.Equal(_partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
    }

    // A .partial file already there is never overwritten: the next free name is .partial.2, then .partial.3 and on.
    [Theory]
    [InlineData(1, "audit-000001.jsonl.partial.2")]
    [InlineData(2, "audit-000001.jsonl.partial.3")]
    public async Task PartialFileNameThatIsTakenGetsTheNextNumber(int taken, string expected)
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.WriteText("audit-000001.jsonl.partial", "older");
        if (taken == 2)
        {
            _folder.WriteText("audit-000001.jsonl.partial.2", "older too");
        }

        _folder.AppendBytes("audit-000001.jsonl", _partial);

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(_partial, _folder.ReadBytes(expected));
        Assert.Equal("older", _folder.ReadText("audit-000001.jsonl.partial"));
        var recovered = ReadChain(_folder.FirstLogPath)[^2];
        Assert.Equal("chain_recovered", Text(recovered, "type"));
        Assert.Equal("partial_line", Text(recovered, "reason"));
        Assert.Equal(expected, Text(recovered, "partial_file"));
    }

    // Section 7.6: a rotation that stopped before the new file's first line was complete leaves it holding only part of
    // a line. The part is moved, and the file goes on from the last entry of the file before it.
    [Fact]
    public async Task SecondLogFileHoldingOnlyPartOfALineGoesOnFromTheFirst()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var lastOfFirst = ReadChain(_folder.FirstLogPath)[^1];
        _folder.WriteBytes("audit-000002.jsonl", _partial);

        using var log = new TestLog();
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
        {
            var after = await writer.AppendAsync(new JsonObject { ["type"] = "after" }, TestContext.Current.CancellationToken);
            Assert.Equal(5, after.Seq);
        }

        Assert.Equal(_partial, _folder.ReadBytes("audit-000002.jsonl.partial"));
        Assert.Equal(
            "audit-000001.jsonl,audit-000002.jsonl,audit-000002.jsonl.partial,gravenward.lock,instance_id",
            Joined(_folder.FileNames()));
        var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("file_rotated,chain_recovered,gateway_start,after", Types(second));
        Assert.Equal("audit-000001.jsonl", Text(second[0], "old_file"));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "old_last_hash"));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "prev_hash"));
        Assert.Equal("partial_line", Text(second[1], "reason"));
        Assert.Equal("audit-000002.jsonl.partial", Text(second[1], "partial_file"));
        Assert.Equal("chain_start,gateway_start,file_rotated,chain_recovered,gateway_start,after", Types(ReadFolderChain(_folder.Root)));

        var secondPath = _folder.PathOf("audit-000002.jsonl");
        Assert.Equal(
            $"gravenward: audit: moved a partly written last line of {secondPath} ({_partial.Length} bytes) to audit-000002.jsonl.partial (AUD-12)"
                + $"|gravenward: audit: {secondPath} holds no complete line: continuing the chain from the last entry of audit-000001.jsonl (AUD-7, AUD-12)",
            string.Join("|", log.Lines));
    }

    // The same with an empty second file: nothing to move, so no chain_recovered.
    [Fact]
    public async Task EmptySecondLogFileGoesOnFromTheFirst()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var lastOfFirst = ReadChain(_folder.FirstLogPath)[^1];
        _folder.WriteBytes("audit-000002.jsonl", []);

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal("audit-000001.jsonl,audit-000002.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
        var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("file_rotated,gateway_start", Types(second));
        Assert.Equal("audit-000001.jsonl", Text(second[0], "old_file"));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "old_last_hash"));
        Assert.Equal(4, ReadFolderChain(_folder.Root).Count);
    }

    // Owner-required (section 7.6, empty highest file): a rotation cut short leaves an empty highest file, and the file
    // before it also ends in part of a line (a write cut short before the rotation). That file is recovered first: its
    // part is moved to its own .partial file and its whole lines are kept. The empty file then begins with file_rotated,
    // linked to the last complete entry of the file before, followed by chain_recovered for the move, then gateway_start.
    [Fact]
    public async Task EmptyHighestLogFileWhosePreviousFileEndsInAPartialLineRecoversItAndGoesOn()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var firstLines = _folder.ReadBytes("audit-000001.jsonl");
        var lastOfFirst = ReadChain(_folder.FirstLogPath)[^1];
        _folder.AppendBytes("audit-000001.jsonl", _partial);
        _folder.WriteBytes("audit-000002.jsonl", []);

        using var log = new TestLog();
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
        {
            var after = await writer.AppendAsync(new JsonObject { ["type"] = "after" }, TestContext.Current.CancellationToken);
            Assert.Equal(5, after.Seq);
        }

        Assert.Equal(_partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
        Assert.Equal(firstLines, _folder.ReadBytes("audit-000001.jsonl"));
        Assert.Equal(
            "audit-000001.jsonl,audit-000001.jsonl.partial,audit-000002.jsonl,gravenward.lock,instance_id",
            Joined(_folder.FileNames()));
        var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("file_rotated,chain_recovered,gateway_start,after", Types(second));
        Assert.Equal("audit-000001.jsonl", Text(second[0], "old_file"));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "old_last_hash"));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "prev_hash"));
        Assert.Equal("partial_line", Text(second[1], "reason"));
        Assert.Equal("audit-000001.jsonl.partial", Text(second[1], "partial_file"));
        Assert.Equal(_partial.Length, Number(second[1], "partial_bytes"));
        Assert.Equal("chain_start,gateway_start,file_rotated,chain_recovered,gateway_start,after", Types(ReadFolderChain(_folder.Root)));

        Assert.Equal(
            $"gravenward: audit: moved a partly written last line of {_folder.FirstLogPath} ({_partial.Length} bytes) to audit-000001.jsonl.partial (AUD-12)"
                + $"|gravenward: audit: {_folder.PathOf("audit-000002.jsonl")} holds no complete line: continuing the chain from the last entry of audit-000001.jsonl (AUD-7, AUD-12)",
            string.Join("|", log.Lines));
        Assert.DoesNotContain(log.Lines, line => line.Contains("secret", StringComparison.Ordinal));
    }

    // Both files cut short: each part is moved to its own .partial file, and chain_recovered records each move in file
    // order, after file_rotated.
    [Fact]
    public async Task HighestLogFileHoldingOnlyPartOfALineAfterACutOffFileRecoversBoth()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var lastOfFirst = ReadChain(_folder.FirstLogPath)[^1];
        var otherPart = Encoding.UTF8.GetBytes("{\"hash\":\"0f8f");
        _folder.AppendBytes("audit-000001.jsonl", _partial);
        _folder.WriteBytes("audit-000002.jsonl", otherPart);

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(_partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
        Assert.Equal(otherPart, _folder.ReadBytes("audit-000002.jsonl.partial"));
        var second = ReadEntries(_folder.PathOf("audit-000002.jsonl"));
        Assert.Equal("file_rotated,chain_recovered,chain_recovered,gateway_start", Types(second));
        Assert.Equal(Text(lastOfFirst, "hash"), Text(second[0], "old_last_hash"));
        Assert.Equal("partial_line", Text(second[1], "reason"));
        Assert.Equal("audit-000001.jsonl.partial", Text(second[1], "partial_file"));
        Assert.Equal("partial_line", Text(second[2], "reason"));
        Assert.Equal("audit-000002.jsonl.partial", Text(second[2], "partial_file"));
        Assert.Equal(otherPart.Length, Number(second[2], "partial_bytes"));
        Assert.Equal(6, ReadFolderChain(_folder.Root).Count);
    }

    // Owner-required (section 7.6, partial last line): a first start that stopped while writing chain_start leaves
    // instance_id and an audit-000001.jsonl holding only part of chain_start. The part is moved and the file cut back to
    // 0 bytes, so the unfinished first start rule of section 7.5 applies: the same instance_id, chain_start at seq 0 and
    // a warning. chain_recovered then records the move, and gateway_start follows.
    [Fact]
    public async Task PartialChainStartBecomesAnUnfinishedFirstStart()
    {
        byte[] partOfChainStart;
        string instanceId;
        using (var other = new TestAuditFolder())
        {
            await TestWriters.RunOnceAsync(other.Root);
            var bytes = other.ReadBytes("audit-000001.jsonl");
            var firstLine = bytes[..Array.IndexOf(bytes, (byte)'\n')];
            Assert.Equal("chain_start", Text(JsonNode.Parse(firstLine)!.AsObject(), "type"));
            partOfChainStart = firstLine[..(firstLine.Length / 2)];
            instanceId = other.ReadText("instance_id");
        }

        _folder.WriteText("instance_id", instanceId);
        _folder.WriteBytes("audit-000001.jsonl", partOfChainStart);

        using var log = new TestLog();
        await using (await TestWriters.StartAsync(TestWriters.Options(_folder.Root, log: log)))
        {
        }

        Assert.Equal(partOfChainStart, _folder.ReadBytes("audit-000001.jsonl.partial"));
        Assert.Equal(instanceId, _folder.ReadText("instance_id"));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,chain_recovered,gateway_start", Types(entries));
        Assert.Equal(0L, Number(entries[0], "seq"));
        Assert.Equal(instanceId.TrimEnd('\n'), Text(entries[0], "instance_id"));
        Assert.Equal("partial_line", Text(entries[1], "reason"));
        Assert.Equal("audit-000001.jsonl.partial", Text(entries[1], "partial_file"));
        Assert.Equal(partOfChainStart.Length, Number(entries[1], "partial_bytes"));
        Assert.Equal(2, log.Lines.Count);
        Assert.Contains("warning: ", log.Lines[0], StringComparison.Ordinal);
        Assert.Contains("finishing a first start that was interrupted, with the same instance_id", log.Lines[0], StringComparison.Ordinal);
        Assert.Contains("moved a partly written last line of", log.Lines[1], StringComparison.Ordinal);
    }

    // The same with a part that is not JSON at all: the bytes are never read as an entry.
    [Fact]
    public async Task FirstLogFileHoldingOnlyPartOfALineFinishesTheFirstStart()
    {
        _folder.WriteText("instance_id", _instanceId + "\n");
        _folder.WriteBytes("audit-000001.jsonl", _partial);

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(_partial, _folder.ReadBytes("audit-000001.jsonl.partial"));
        var entries = ReadChain(_folder.FirstLogPath);
        Assert.Equal("chain_start,chain_recovered,gateway_start", Types(entries));
        Assert.Equal(_instanceId, Text(entries[0], "instance_id"));
        Assert.Equal("partial_line", Text(entries[1], "reason"));
        Assert.Equal(_partial.Length, Number(entries[1], "partial_bytes"));
    }

    // A part as long as a whole line can be is still a partly written line.
    [Fact]
    public async Task PartAsLongAsALineIsMoved()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var part = new byte[AuditWriter.MaxLineBytes];
        part.AsSpan().Fill((byte)'p');
        _folder.AppendBytes("audit-000001.jsonl", part);

        await TestWriters.RunOnceAsync(_folder.Root);

        Assert.Equal(part, _folder.ReadBytes("audit-000001.jsonl.partial"));
        Assert.Equal("chain_start,gateway_start,chain_recovered,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
    }

    private static IEnumerable<string> Names(JsonObject entry) => entry.Select(member => member.Key).Order(StringComparer.Ordinal);
}
