using System.Buffers;

namespace Gravenward.Cli.Verify;

internal enum LogLineKind
{
    /// <summary>A complete line; <see cref="LogLineReader.Line"/> holds it without its LF.</summary>
    Line,

    /// <summary>A complete line longer than the limit; only its length is kept.</summary>
    TooLong,

    /// <summary>Bytes after the last LF at the end of the file: a partly written line (AUD-12).</summary>
    Partial,

    End,
}

/// <summary>
/// Reads a log file line by line without loading it whole, opened for reading only and shared with a gateway that may be
/// writing it (VER-5). A line is kept only up to the writer's limit, so a file with no LF costs no more memory than that.
/// </summary>
internal sealed class LogLineReader : IDisposable
{
    private const int _bufferBytes = 64 * 1024;

    private readonly FileStream _stream;
    private readonly int _maxLineBytes;
    private readonly byte[] _buffer = new byte[_bufferBytes];
    private readonly ArrayBufferWriter<byte> _pending = new();
    private int _start;
    private int _end;
    private bool _atEnd;
    private ReadOnlyMemory<byte> _line;

    public LogLineReader(string path, long offset, int maxLineBytes)
    {
        _maxLineBytes = maxLineBytes;
        _stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.ReadWrite | FileShare.Delete,
            BufferSize = 0,
            Options = FileOptions.SequentialScan,
        });
        if (offset > 0)
        {
            _stream.Position = offset;
        }

        Position = offset;
    }

    /// <summary>The offset just after the last line returned, LF included.</summary>
    public long Position { get; private set; }

    /// <summary>
    /// The line <see cref="Next"/> returned, valid until the next call. For <see cref="LogLineKind.Partial"/>, the bytes
    /// after the last LF when they are within the limit, and empty otherwise.
    /// </summary>
    public ReadOnlySpan<byte> Line => _line.Span;

    /// <summary>The length in bytes of the last line, too long line or partial line returned.</summary>
    public long Length { get; private set; }

    public LogLineKind Next()
    {
        _pending.ResetWrittenCount();
        _line = ReadOnlyMemory<byte>.Empty;
        long length = 0;
        var direct = true;
        while (true)
        {
            if (_start == _end && !Fill())
            {
                if (length == 0)
                {
                    return LogLineKind.End;
                }

                Length = length;
                Position += length;
                _line = length <= _maxLineBytes ? _pending.WrittenMemory : ReadOnlyMemory<byte>.Empty;
                return LogLineKind.Partial;
            }

            ReadOnlySpan<byte> available = _buffer.AsSpan(_start, _end - _start);
            var lf = available.IndexOf((byte)'\n');
            var take = lf < 0 ? available.Length : lf;
            if (lf >= 0 && direct)
            {
                // The whole line is in the buffer: no copy.
                _line = _buffer.AsMemory(_start, take);
            }
            else if (length + take <= _maxLineBytes)
            {
                _pending.Write(available[..take]);
                direct = false;
            }
            else
            {
                direct = false;
            }

            length += take;
            if (lf < 0)
            {
                _start = _end;
                continue;
            }

            _start += take + 1;
            Position += length + 1;
            Length = length;
            if (length > _maxLineBytes)
            {
                _line = ReadOnlyMemory<byte>.Empty;
                return LogLineKind.TooLong;
            }

            if (!direct)
            {
                _line = _pending.WrittenMemory;
            }

            return LogLineKind.Line;
        }
    }

    public void Dispose()
    {
        _stream.Dispose();
        GC.SuppressFinalize(this);
    }

    private bool Fill()
    {
        if (_atEnd)
        {
            return false;
        }

        _start = 0;
        _end = _stream.Read(_buffer, 0, _buffer.Length);
        if (_end == 0)
        {
            _atEnd = true;
            return false;
        }

        return true;
    }
}
