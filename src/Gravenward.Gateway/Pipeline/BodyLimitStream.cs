namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// RTE-9, RTE-18: the request body as forwarded, counted against the route's limit. Reading past the limit calls
/// <c>onLimitPassed</c> once (which cancels the call to the older system) and throws, so the bytes past the limit are never
/// sent. The inner stream is not owned.
/// </summary>
internal sealed class BodyLimitStream : Stream
{
    private readonly Stream _inner;
    private readonly long _maxBytes;
    private readonly Action _onLimitPassed;
    private long _bytesRead;
    private bool _limitPassed;

    public BodyLimitStream(Stream inner, long maxBytes, Action onLimitPassed)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        ArgumentNullException.ThrowIfNull(onLimitPassed);
        _inner = inner;
        _maxBytes = maxBytes;
        _onLimitPassed = onLimitPassed;
    }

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
        ThrowIfLimitPassed();
        return Count(_inner.Read(buffer));
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfLimitPassed();
        return Count(await _inner.ReadAsync(buffer, cancellationToken));
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private int Count(int read)
    {
        _bytesRead += read;
        if (_bytesRead > _maxBytes)
        {
            _limitPassed = true;
            _onLimitPassed();
            ThrowIfLimitPassed();
        }

        return read;
    }

    private void ThrowIfLimitPassed()
    {
        if (_limitPassed)
        {
            throw new BodyTooLargeException();
        }
    }
}

/// <summary>The request body passed the route's limit (RTE-18).</summary>
internal sealed class BodyTooLargeException : IOException
{
    public BodyTooLargeException()
        : base("The request body is larger than the route allows.")
    {
    }

    public BodyTooLargeException(string message)
        : base(message)
    {
    }

    public BodyTooLargeException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
