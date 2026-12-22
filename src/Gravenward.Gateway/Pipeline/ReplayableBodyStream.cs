using System.Buffers;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// The request body as the decision engine reads it on a SOAP route (RTE-9, POL-6), and then as it is forwarded.
/// While recording, every byte read is also kept in pooled memory, up to <c>maxRecordedBytes</c>. After
/// <see cref="StartReplay"/>, reads return the kept bytes first and then the rest of the body unchanged, since the SOAP
/// reader may stop before the end. Nothing is written to disk. The inner stream is not owned.
/// </summary>
internal sealed class ReplayableBodyStream : Stream
{
    private const int _chunkSize = 16 * 1024;

    private readonly Stream _inner;
    private readonly long _maxRecordedBytes;
    private readonly List<byte[]> _chunks = [];
    private long _recorded;
    private long _replayPosition;
    private bool _replaying;
    private bool _disposed;

    public ReplayableBodyStream(Stream inner, long maxRecordedBytes)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRecordedBytes);
        _inner = inner;
        _maxRecordedBytes = maxRecordedBytes;
    }

    public long RecordedBytes => _recorded;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public void StartReplay()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _replaying = true;
        _replayPosition = 0;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_replaying && _replayPosition < _recorded)
        {
            return CopyRecorded(buffer);
        }

        var read = _inner.Read(buffer);
        Record(buffer[..read]);
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_replaying && _replayPosition < _recorded)
        {
            return CopyRecorded(buffer.Span);
        }

        var read = await _inner.ReadAsync(buffer, cancellationToken);
        Record(buffer.Span[..read]);
        return read;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            foreach (var chunk in _chunks)
            {
                ArrayPool<byte>.Shared.Return(chunk);
            }

            _chunks.Clear();
        }

        base.Dispose(disposing);
    }

    private void Record(ReadOnlySpan<byte> data)
    {
        if (_replaying || data.IsEmpty)
        {
            return;
        }

        if (_recorded + data.Length > _maxRecordedBytes)
        {
            // The SOAP reader stops one byte past the route's limit, so this is never reached with a correct cap.
            throw new InvalidOperationException("The request body read for the decision is larger than any route allows.");
        }

        while (!data.IsEmpty)
        {
            var offset = (int)(_recorded % _chunkSize);
            if (offset == 0)
            {
                _chunks.Add(ArrayPool<byte>.Shared.Rent(_chunkSize));
            }

            var count = Math.Min(_chunkSize - offset, data.Length);
            data[..count].CopyTo(_chunks[^1].AsSpan(offset));
            data = data[count..];
            _recorded += count;
        }
    }

    private int CopyRecorded(Span<byte> buffer)
    {
        var copied = 0;
        while (copied < buffer.Length && _replayPosition < _recorded)
        {
            var chunk = _chunks[(int)(_replayPosition / _chunkSize)];
            var offset = (int)(_replayPosition % _chunkSize);
            var available = (int)Math.Min(_chunkSize - offset, _recorded - _replayPosition);
            var count = Math.Min(available, buffer.Length - copied);
            chunk.AsSpan(offset, count).CopyTo(buffer[copied..]);
            copied += count;
            _replayPosition += count;
        }

        return copied;
    }
}
