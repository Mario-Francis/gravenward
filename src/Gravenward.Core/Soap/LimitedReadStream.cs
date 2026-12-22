namespace Gravenward.Core.Soap;

// Reads the request body up to the route's limit (RTE-9). Once more than the limit has been read it reports end of
// stream, so the XML reader stops, and LimitExceeded tells the caller why. The inner stream is not owned.
internal sealed class LimitedReadStream : Stream
{
    private readonly Stream _inner;
    private readonly long _maxBytes;
    private readonly CancellationToken _cancellationToken;
    private long _bytesRead;

    public LimitedReadStream(Stream inner, long maxBytes, CancellationToken cancellationToken)
    {
        _inner = inner;
        _maxBytes = maxBytes;
        _cancellationToken = cancellationToken;
    }

    public bool LimitExceeded => _bytesRead > _maxBytes;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        _cancellationToken.ThrowIfCancellationRequested();
        var allowed = Allowed(buffer.Length);
        if (allowed == 0)
        {
            return 0;
        }

        var read = _inner.Read(buffer[..allowed]);
        _bytesRead += read;
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        // XmlReader.ReadAsync takes no token, so it calls this without one; fall back to the caller's token.
        var token = cancellationToken.CanBeCanceled ? cancellationToken : _cancellationToken;
        token.ThrowIfCancellationRequested();
        var allowed = Allowed(buffer.Length);
        if (allowed == 0)
        {
            return 0;
        }

        var read = await _inner.ReadAsync(buffer[..allowed], token);
        _bytesRead += read;
        return read;
    }

    public async Task DrainAsync(CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        while (await ReadAsync(buffer.AsMemory(), cancellationToken) > 0)
        {
        }
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private int Allowed(int requested)
    {
        if (requested == 0 || LimitExceeded)
        {
            return 0;
        }

        // One byte past the limit is enough to know the body is too large.
        var remaining = _maxBytes - _bytesRead;
        return remaining >= requested ? requested : (int)remaining + 1;
    }
}
