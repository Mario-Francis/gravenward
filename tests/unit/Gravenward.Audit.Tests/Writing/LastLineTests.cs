using System.Text;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Writing;

// T11: a restart reads only the end of the newest log file, backwards in 4096-byte pieces (proposal 4). T12: and how many
// bytes of a partly written line follow the last LF (AUD-12).
public sealed class LastLineTests : IDisposable
{
    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4094)]
    [InlineData(4095)]
    [InlineData(4096)]
    [InlineData(4097)]
    [InlineData(12_289)]
    public void LastLineIsReadWhateverItsLength(int length)
    {
        var last = new string('b', length);
        _folder.WriteText("log", "aaa\n" + last + "\n");

        var tail = AuditFolder.ReadTail(_folder.PathOf("log"));

        Assert.Equal(LastLineStatus.Ok, tail.Status);
        Assert.Equal(last, Encoding.UTF8.GetString(tail.LastLine));
        Assert.Equal(0, tail.PartialBytes);
        Assert.Equal(tail.Length, tail.CompleteLength);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(4096)]
    [InlineData(9000)]
    public void OnlyLineIsRead(int length)
    {
        var only = new string('c', length);
        _folder.WriteText("log", only + "\n");

        var tail = AuditFolder.ReadTail(_folder.PathOf("log"));

        Assert.Equal(LastLineStatus.Ok, tail.Status);
        Assert.Equal(only, Encoding.UTF8.GetString(tail.LastLine));
    }

    [Fact]
    public void EmptyFileHasNoCompleteLine()
    {
        _folder.WriteText("empty", string.Empty);

        var tail = AuditFolder.ReadTail(_folder.PathOf("empty"));

        Assert.Equal(new LogTail(LastLineStatus.NoCompleteLine, 0, 0, tail.LastLine), tail);
        Assert.Empty(tail.LastLine);
    }

    // The bytes after the last LF are a partly written line; the last complete line is the one before them.
    [Theory]
    [InlineData(1)]
    [InlineData(4095)]
    [InlineData(4096)]
    [InlineData(10_000)]
    public void PartlyWrittenLineAfterTheLastLfIsCounted(int partial)
    {
        _folder.WriteText("log", "aaa\nbbb\n" + new string('p', partial));

        var tail = AuditFolder.ReadTail(_folder.PathOf("log"));

        Assert.Equal(LastLineStatus.Ok, tail.Status);
        Assert.Equal("bbb", Encoding.UTF8.GetString(tail.LastLine));
        Assert.Equal(8, tail.CompleteLength);
        Assert.Equal(partial, tail.PartialBytes);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5000)]
    public void FileHoldingOnlyPartOfALineHasNoCompleteLine(int partial)
    {
        _folder.WriteText("log", new string('p', partial));

        var tail = AuditFolder.ReadTail(_folder.PathOf("log"));

        Assert.Equal(LastLineStatus.NoCompleteLine, tail.Status);
        Assert.Equal(0, tail.CompleteLength);
        Assert.Equal(partial, tail.PartialBytes);
    }

    [Fact]
    public void LineAtTheLimitIsReadAndOneByteMoreIsTooLong()
    {
        _folder.WriteText("at-limit", "aaa\n" + new string('d', AuditWriter.MaxLineBytes) + "\n");
        _folder.WriteText("over-limit", "aaa\n" + new string('d', AuditWriter.MaxLineBytes + 1) + "\n");

        var atLimit = AuditFolder.ReadTail(_folder.PathOf("at-limit"));
        Assert.Equal(LastLineStatus.Ok, atLimit.Status);
        Assert.Equal(AuditWriter.MaxLineBytes, atLimit.LastLine.Length);
        Assert.Equal(LastLineStatus.TooLong, AuditFolder.ReadTail(_folder.PathOf("over-limit")).Status);
    }

    // A partly written line is never longer than a whole line can be.
    [Fact]
    public void PartAtTheLimitIsCountedAndOneByteMoreIsTooLong()
    {
        _folder.WriteText("at-limit", "aaa\n" + new string('p', AuditWriter.MaxLineBytes));
        _folder.WriteText("over-limit", "aaa\n" + new string('p', AuditWriter.MaxLineBytes + 1));
        _folder.WriteText("alone-over-limit", new string('p', AuditWriter.MaxLineBytes + 1));

        var atLimit = AuditFolder.ReadTail(_folder.PathOf("at-limit"));
        Assert.Equal(LastLineStatus.Ok, atLimit.Status);
        Assert.Equal(AuditWriter.MaxLineBytes, atLimit.PartialBytes);
        Assert.Equal(LastLineStatus.PartialTooLong, AuditFolder.ReadTail(_folder.PathOf("over-limit")).Status);
        Assert.Equal(LastLineStatus.PartialTooLong, AuditFolder.ReadTail(_folder.PathOf("alone-over-limit")).Status);
    }
}
