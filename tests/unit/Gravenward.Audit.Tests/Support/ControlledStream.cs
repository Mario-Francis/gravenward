using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Support;

/// <summary>
/// The log file with test controls: <see cref="Hold"/> keeps writes waiting until <see cref="Release"/> (or
/// <see cref="ReleaseOne"/> lets one go on at a time), <see cref="Fault"/> makes the next write throw, as a full disk
/// would, <see cref="FailPartWay"/> and <see cref="FailAfterLines"/> make it throw after part of it reached the file,
/// and <see cref="SyncFault"/> makes
/// forcing it to disk throw. <see cref="SyncCount"/> counts the times the writer forced it to disk (AUD-10), and
/// <see cref="SyncCountWhenDisposed"/> holds that count as the writer closed it.
/// </summary>
internal sealed class ControlledStream : Stream, IFlushToDisk
{
    private readonly FileStream _inner;
    private readonly Lock _gate = new();
    private TaskCompletionSource _open = Opened();
    private TaskCompletionSource _waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<int> _linesPerWrite = [];
    private volatile Exception? _fault;
    private volatile Exception? _syncFault;
    private Exception? _partWayFault;
    private int _partWayBytes;
    private int _partWayLines = -1;
    private int _syncs;
    private int _syncsWhenDisposed = -1;
    private volatile bool _disposed;

    public ControlledStream(string path)
    {
        _inner = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.Read,
            BufferSize = 0,
        });
    }

    public Exception? Fault
    {
        get => _fault;
        set => _fault = value;
    }

    public Exception? SyncFault
    {
        get => _syncFault;
        set => _syncFault = value;
    }

    public int SyncCount => Volatile.Read(ref _syncs);

    /// <summary><see cref="SyncCount"/> when the stream was disposed; -1 until then.</summary>
    public int SyncCountWhenDisposed => Volatile.Read(ref _syncsWhenDisposed);

    public bool IsDisposed => _disposed;

    /// <summary>Completes when a write is waiting after <see cref="Hold"/>.</summary>
    public Task WriteWaiting
    {
        get
        {
            lock (_gate)
            {
                return _waiting.Task;
            }
        }
    }

    /// <summary>How many lines each write that reached the file held, in order.</summary>
    public IReadOnlyList<int> LinesPerWrite
    {
        get
        {
            lock (_gate)
            {
                return [.. _linesPerWrite];
            }
        }
    }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => _inner.Length;

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>The next write puts only its first <paramref name="bytes"/> in the file, then throws.</summary>
    public void FailPartWay(int bytes, Exception fault)
    {
        lock (_gate)
        {
            _partWayBytes = bytes;
            _partWayLines = -1;
            _partWayFault = fault;
        }
    }

    /// <summary>
    /// The next write puts only its first <paramref name="lines"/> whole lines in the file, LF included, then throws.
    /// </summary>
    public void FailAfterLines(int lines, Exception fault)
    {
        lock (_gate)
        {
            _partWayBytes = 0;
            _partWayLines = lines;
            _partWayFault = fault;
        }
    }

    public void FlushToDisk()
    {
        if (_syncFault is { } fault)
        {
            throw fault;
        }

        _inner.Flush(flushToDisk: true);
        Interlocked.Increment(ref _syncs);
    }

    public void Hold()
    {
        lock (_gate)
        {
            _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public void Release()
    {
        lock (_gate)
        {
            _open.TrySetResult();
        }
    }

    /// <summary>
    /// Lets the write that is waiting go on and keeps holding the ones after it; <see cref="WriteWaiting"/> then
    /// completes when the next one waits. The writer has one write going at a time.
    /// </summary>
    public void ReleaseOne()
    {
        lock (_gate)
        {
            var open = _open;
            _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            open.TrySetResult();
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Task open;
        lock (_gate)
        {
            open = _open.Task;
            _waiting.TrySetResult();
        }

        await open;
        if (_fault is { } fault)
        {
            throw fault;
        }

        Exception? partWay;
        int partWayBytes;
        int partWayLines;
        lock (_gate)
        {
            (partWay, partWayBytes, partWayLines) = (_partWayFault, _partWayBytes, _partWayLines);
            _partWayFault = null;
        }

        if (partWay is not null)
        {
            var length = partWayLines >= 0
                ? LengthOfLines(buffer.Span, partWayLines)
                : Math.Min(partWayBytes, buffer.Length);
            await _inner.WriteAsync(buffer[..length], cancellationToken);
            throw partWay;
        }

        await _inner.WriteAsync(buffer, cancellationToken);
        lock (_gate)
        {
            _linesPerWrite.Add(buffer.Span.Count((byte)'\n'));
        }
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        if (_fault is { } fault)
        {
            throw fault;
        }

        _inner.Write(buffer, offset, count);
    }

    public override void Flush() => _inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            Volatile.Write(ref _syncsWhenDisposed, SyncCount);
            _inner.Dispose();
            _disposed = true;
        }

        base.Dispose(disposing);
    }

    // The length of the first lines (whole, LF included), or of all the bytes when they hold fewer.
    private static int LengthOfLines(ReadOnlySpan<byte> bytes, int lines)
    {
        var length = 0;
        for (var line = 0; line < lines; line++)
        {
            var end = bytes[length..].IndexOf((byte)'\n');
            if (end < 0)
            {
                return bytes.Length;
            }

            length += end + 1;
        }

        return length;
    }

    private static TaskCompletionSource Opened()
    {
        var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        open.SetResult();
        return open;
    }
}
