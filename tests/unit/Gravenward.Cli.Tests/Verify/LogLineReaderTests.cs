using Gravenward.Cli.Verify;

namespace Gravenward.Cli.Tests.Verify;

// T14: the verify tool reads log files line by line, never whole, with lines across its 64 KiB buffer.
public sealed class LogLineReaderTests : IDisposable
{
    private readonly TempFolder _temp = new();

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    private string WriteFile(byte[] bytes)
    {
        var path = Path.Combine(_temp.Root, "log.jsonl");
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static byte[] Line(int length, byte fill) => [.. Enumerable.Repeat(fill, length), (byte)'\n'];

    [Fact]
    public void LinesAcrossTheBufferAreReadWhole()
    {
        int[] lengths = [10, 65_535, 65_536, 70_000, 0, 5, 200_000];
        var bytes = new List<byte>();
        for (var i = 0; i < lengths.Length; i++)
        {
            bytes.AddRange(Line(lengths[i], (byte)('a' + i)));
        }

        bytes.AddRange("abc"u8.ToArray());
        using var reader = new LogLineReader(WriteFile([.. bytes]), 0, 1024 * 1024);

        long position = 0;
        for (var i = 0; i < lengths.Length; i++)
        {
            Assert.Equal(LogLineKind.Line, reader.Next());
            Assert.Equal(lengths[i], reader.Line.Length);
            Assert.True(reader.Line.IndexOfAnyExcept((byte)('a' + i)) < 0, $"line {i + 1}");
            position += lengths[i] + 1;
            Assert.Equal(position, reader.Position);
        }

        Assert.Equal(LogLineKind.Partial, reader.Next());
        Assert.Equal(3, reader.Length);
        Assert.Equal(LogLineKind.End, reader.Next());
    }

    [Fact]
    public void LineOverTheLimitIsTooLongAndTheNextIsStillRead()
    {
        byte[] bytes = [.. Line(100, (byte)'x'), .. Line(101, (byte)'y'), .. Line(3, (byte)'z'), .. Enumerable.Repeat((byte)'p', 150)];
        using var reader = new LogLineReader(WriteFile(bytes), 0, 100);

        Assert.Equal(LogLineKind.Line, reader.Next());
        Assert.Equal(100, reader.Line.Length);
        Assert.Equal(LogLineKind.TooLong, reader.Next());
        Assert.Equal(101, reader.Length);
        Assert.Equal(LogLineKind.Line, reader.Next());
        Assert.True(reader.Line.SequenceEqual("zzz"u8));
        Assert.Equal(LogLineKind.Partial, reader.Next());
        Assert.Equal(150, reader.Length);
        Assert.Equal(LogLineKind.End, reader.Next());
    }

    [Fact]
    public void ReadingStartsAtTheOffsetGiven()
    {
        var path = WriteFile([.. "one\ntwo\nthree\n"u8]);
        using var reader = new LogLineReader(path, 4, 100);

        Assert.Equal(LogLineKind.Line, reader.Next());
        Assert.True(reader.Line.SequenceEqual("two"u8));
        Assert.Equal(8, reader.Position);
        Assert.Equal(LogLineKind.Line, reader.Next());
        Assert.Equal(LogLineKind.End, reader.Next());
    }

    [Fact]
    public void EmptyFileHasNoLines()
    {
        using var reader = new LogLineReader(WriteFile([]), 0, 100);

        Assert.Equal(LogLineKind.End, reader.Next());
    }
}
