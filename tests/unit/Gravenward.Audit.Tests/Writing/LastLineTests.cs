using System.Text;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Writing;

// T11: a restart reads only the end of the newest log file, backwards in 4096-byte pieces (proposal 4).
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

        Assert.Equal(LastLineStatus.Ok, AuditFolder.ReadLastLine(_folder.PathOf("log"), out var line));

        Assert.Equal(last, Encoding.UTF8.GetString(line));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(4096)]
    [InlineData(9000)]
    public void OnlyLineIsRead(int length)
    {
        var only = new string('c', length);
        _folder.WriteText("log", only + "\n");

        Assert.Equal(LastLineStatus.Ok, AuditFolder.ReadLastLine(_folder.PathOf("log"), out var line));

        Assert.Equal(only, Encoding.UTF8.GetString(line));
    }

    [Fact]
    public void EmptyAndUnterminatedFilesAreReported()
    {
        _folder.WriteText("empty", string.Empty);
        _folder.WriteText("unterminated", "aaa\nbbb");

        Assert.Equal(LastLineStatus.EmptyFile, AuditFolder.ReadLastLine(_folder.PathOf("empty"), out _));
        Assert.Equal(LastLineStatus.Unterminated, AuditFolder.ReadLastLine(_folder.PathOf("unterminated"), out _));
    }

    [Fact]
    public void LineAtTheLimitIsReadAndOneByteMoreIsTooLong()
    {
        _folder.WriteText("at-limit", "aaa\n" + new string('d', AuditWriter.MaxLineBytes) + "\n");
        _folder.WriteText("over-limit", "aaa\n" + new string('d', AuditWriter.MaxLineBytes + 1) + "\n");

        Assert.Equal(LastLineStatus.Ok, AuditFolder.ReadLastLine(_folder.PathOf("at-limit"), out var line));
        Assert.Equal(AuditWriter.MaxLineBytes, line.Length);
        Assert.Equal(LastLineStatus.TooLong, AuditFolder.ReadLastLine(_folder.PathOf("over-limit"), out _));
    }
}
