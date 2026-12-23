using System.Buffers;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

/// <summary>
/// The one writer of an audit folder (AUD-8). Callers queue entries with <see cref="AppendAsync"/>; one background task
/// takes the lock (AUD-13), opens or continues the chain (AUD-5, AUD-6), writes <c>chain_start</c> on the first start
/// and <c>gateway_start</c> on every start, then writes queued entries in order, each with <c>v</c>, <c>seq</c>,
/// <c>ts</c>, <c>instance_id</c>, <c>prev_hash</c> and <c>hash</c> (section 7.3).
/// </summary>
public sealed class AuditWriter : IAsyncDisposable
{
    /// <summary>Entries waiting to be written; one more is refused at once (AUD-9).</summary>
    public const int QueueCapacity = 10_000;

    /// <summary>
    /// The longest line the writer writes, without its LF. A restart reads the last line back, so this bounds what it
    /// reads.
    /// </summary>
    public const int MaxLineBytes = 1024 * 1024;

    internal const int DefaultMaxBatchEntries = 256;

    private const int _formatVersion = 1;
    private const string _logPrefix = "gravenward: audit: ";

    private readonly AuditWriterOptions _options;
    private readonly string _folder;
    private readonly Channel<PendingEntry> _queue;
    private readonly CancellationTokenSource _stopping = new();
    private readonly TaskCompletionSource<AuditWriterState> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Lock _gate = new();
    private readonly ArrayBufferWriter<byte> _batch = new();
    private readonly AuditWriterState _queueFullState;

    private volatile AuditWriterState _state = AuditWriterState.NotStarted;
    private Task? _run;
    private bool _disposing;

    // Section 7.5, under _gate: set when an append finds the queue full; cleared once a batch counted after that append
    // began has been written and the queue is below half full.
    private bool _queueFull;
    private long _queueFullMark;

    // Batches written; AppendAsync reads it without the lock.
    private long _batchesWritten;

    // Used only by the background task, and by DisposeAsync once that task has ended.
    private FileStream? _lockFile;
    private Stream? _log;
    private string _logPath = string.Empty;
    private string _instanceId = string.Empty;
    private long _nextSeq;
    private string _prevHash = EntryHash.ZeroHash;

    public AuditWriter(AuditWriterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Folder);
        ArgumentNullException.ThrowIfNull(options.GatewayStart);
        ArgumentNullException.ThrowIfNull(options.TimeProvider);
        ArgumentNullException.ThrowIfNull(options.Log);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.QueueCapacity, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxBatchEntries, 1);
        _options = options;
        _folder = Path.GetFullPath(options.Folder);
        _queueFullState = new AuditWriterState(
            AuditWriterStatus.Ready,
            string.Create(
                CultureInfo.InvariantCulture,
                $"the audit queue became full ({options.QueueCapacity} entries); not ready until a write succeeds and the queue is below half full (AUD-9)"),
            QueueFull: true);
        _queue = Channel.CreateBounded<PendingEntry>(new BoundedChannelOptions(options.QueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    /// <summary>The full path of the audit folder.</summary>
    public string Folder => _folder;

    /// <summary>
    /// Ready for OPS-2 only when <see cref="AuditWriterState.IsReady"/>: <see cref="AuditWriterStatus.Ready"/> and the
    /// queue not left full (section 7.5).
    /// </summary>
    public AuditWriterState State
    {
        get
        {
            var state = _state;
            return state.Status == AuditWriterStatus.Ready && QueueStillFull() ? _queueFullState : state;
        }
    }

    /// <summary>
    /// Completes when the start has ended: ready, failed, or stopped by <see cref="DisposeAsync"/>. It does not complete
    /// while the writer waits for the lock.
    /// </summary>
    public Task<AuditWriterState> Started => _started.Task;

    /// <summary>Starts the background task and returns at once. Nothing in the folder is touched before this.</summary>
    public void Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposing, this);
            if (_run is not null)
            {
                throw new InvalidOperationException("The audit writer has already been started.");
            }

            _state = AuditWriterState.Starting;
            _run = Task.Run(RunAsync, CancellationToken.None);
        }
    }

    /// <summary>
    /// Queues an entry and completes once its line has been written to the file, or at once when it cannot be queued.
    /// <paramref name="entryFields"/> holds <c>type</c> and the fields of that type; the writer adds the common fields
    /// to it, so the caller hands it over and must not change it afterwards. A member with no value is left out, never
    /// null. Cancelling stops the wait only: an entry already queued is still written.
    /// </summary>
    /// <exception cref="ArgumentException">A reserved field is present, or <c>type</c> is missing or not a string.</exception>
    public async ValueTask<AuditAppendResult> AppendAsync(JsonObject entryFields, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entryFields);
        CheckFields(entryFields);
        cancellationToken.ThrowIfCancellationRequested();

        var state = _state;
        if (state.Status != AuditWriterStatus.Ready)
        {
            return AuditAppendResult.NotWritten(NotWrittenStatus(state));
        }

        // Read before the queue is tried, so that only a batch written after this point can end a full queue.
        var batchesBefore = Interlocked.Read(ref _batchesWritten);
        var pending = new PendingEntry(entryFields);
        if (!_queue.Writer.TryWrite(pending))
        {
            // Either the queue is full, or the writer failed or stopped and closed the queue.
            state = _state;
            if (state.Status != AuditWriterStatus.Ready)
            {
                return AuditAppendResult.NotWritten(NotWrittenStatus(state));
            }

            MarkQueueFull(batchesBefore);
            return AuditAppendResult.NotWritten(AuditAppendStatus.QueueFull);
        }

        return await pending.Completion.Task.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Writes the entries already queued, then closes the log file and releases the lock. A writer still waiting for
    /// the lock stops waiting. Calling it again waits for the first call.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        Task? run;
        lock (_gate)
        {
            if (_disposing)
            {
                run = null;
            }
            else
            {
                _disposing = true;
                _state = AuditWriterState.Stopped;
                run = _run ?? Task.CompletedTask;
            }
        }

        if (run is null)
        {
            await _disposed.Task;
            return;
        }

        try
        {
            _queue.Writer.TryComplete();
            await _stopping.CancelAsync();
            await run;
        }
        finally
        {
            await CloseFilesAsync();
            _stopping.Dispose();
            _started.TrySetResult(_state);
            _disposed.TrySetResult();
        }
    }

    private static void CheckFields(JsonObject entryFields)
    {
        foreach (var name in AuditFields.Reserved)
        {
            if (entryFields.ContainsKey(name))
            {
                throw new ArgumentException($"The writer sets the {name} field; leave it out.", nameof(entryFields));
            }
        }

        if (entryFields[AuditFields.Type] is not JsonValue type
            || !type.TryGetValue<string>(out var typeName)
            || typeName.Length == 0)
        {
            throw new ArgumentException("The entry needs a type field that is a non-empty string.", nameof(entryFields));
        }
    }

    private static AuditAppendStatus NotWrittenStatus(AuditWriterState state) => state.Status switch
    {
        AuditWriterStatus.Failed => AuditAppendStatus.Failed,
        AuditWriterStatus.Stopped => AuditAppendStatus.Stopped,
        _ => AuditAppendStatus.NotReady,
    };

    // RFC 3339 in UTC with milliseconds (section 7.2, AUD-14).
    private static string FormatTimestamp(DateTimeOffset now) =>
        now.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);

    private async Task RunAsync()
    {
        try
        {
            if (await TakeLockAsync(_stopping.Token) && await OpenChainAsync())
            {
                SetState(AuditWriterState.Ready);
                _started.TrySetResult(_state);
                await WriteQueuedAsync();
            }
        }
        catch (OperationCanceledException)
        {
            // Stopped while waiting for the lock.
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fail($"the audit writer stopped on an unexpected {ex.GetType().Name}");
        }
        finally
        {
            _queue.Writer.TryComplete();
            var leftOver = AuditAppendResult.NotWritten(NotWrittenStatus(_state));
            while (_queue.Reader.TryRead(out var pending))
            {
                pending.Completion.TrySetResult(leftOver);
            }

            _started.TrySetResult(_state);
        }
    }

    // Nothing in the folder is read or written before the lock is held (proposal 3).
    private async Task<bool> TakeLockAsync(CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(_folder);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fail($"cannot create the audit folder {_folder}: {Describe(ex)}");
            return false;
        }

        var lockPath = Path.Combine(_folder, AuditFolder.LockFileName);
        var waited = false;
        while (true)
        {
            try
            {
                _lockFile = AuditLock.Open(lockPath);
                if (waited)
                {
                    Log($"took the lock on {lockPath}");
                }

                return true;
            }
            catch (IOException ex) when (AuditLock.IsHeldElsewhere(ex))
            {
                if (!waited)
                {
                    waited = true;
                    SetState(new AuditWriterState(AuditWriterStatus.WaitingForLock, $"another process holds the lock on {lockPath}"));
                    Log($"another process holds the lock on {lockPath}; not ready until it is released (AUD-13)");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Fail($"cannot open the lock file {lockPath}: {Describe(ex)}");
                return false;
            }

            await Task.Delay(_options.LockRetryInterval, _options.TimeProvider, cancellationToken);
        }
    }

    private async Task<bool> OpenChainAsync()
    {
        var entries = new List<JsonObject>(2);
        try
        {
            var found = AuditFolder.Inspect(_folder);
            if (found.Problem is { } problem)
            {
                Fail(problem);
                return false;
            }

            if (found.IsEmpty)
            {
                _instanceId = AuditFolder.CreateInstanceId(_folder);
                _logPath = Path.Combine(_folder, AuditFolder.LogFileName(AuditFolder.FirstLogNumber));
                _nextSeq = 0;
                _prevHash = EntryHash.ZeroHash;
                entries.Add(new JsonObject { [AuditFields.Type] = AuditFields.ChainStart });
            }
            else
            {
                _instanceId = found.InstanceId!;
                _logPath = found.LogPath!;
                _nextSeq = found.NextSeq;
                _prevHash = found.PrevHash!;
            }

            _log = _options.OpenLog is { } open ? open(_logPath) : OpenLogFile(_logPath);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fail($"cannot open the audit chain in {_folder}: {Describe(ex)}");
            return false;
        }

        entries.Add(GatewayStartEntry());
        _batch.Clear();
        var seq = _nextSeq;
        var prevHash = _prevHash;
        foreach (var entry in entries)
        {
            var line = FormatLine(entry, seq, prevHash, out var hash);
            AddLine(line);
            seq++;
            prevHash = hash;
        }

        if (!await TryWriteBatchAsync())
        {
            return false;
        }

        _nextSeq = seq;
        _prevHash = prevHash;
        return true;
    }

    private JsonObject GatewayStartEntry()
    {
        var start = _options.GatewayStart;
        var entry = new JsonObject
        {
            [AuditFields.Type] = AuditFields.GatewayStart,
            ["version"] = start.Version,
            ["commit"] = start.Commit,
            ["build_date"] = start.BuildDate,
            ["policy_hash"] = start.PolicyHash,
        };

        // IDN-12. Left out when false: a field with no value is never written (section 7.3).
        if (start.AllowHttpIssuers)
        {
            entry["allow_http_issuers"] = true;
        }

        return entry;
    }

    private async Task WriteQueuedAsync()
    {
        var reader = _queue.Reader;
        var maxBatchEntries = _options.MaxBatchEntries;
        var batch = new List<(PendingEntry Entry, AuditAppendResult Result)>(maxBatchEntries);
        while (await reader.WaitToReadAsync())
        {
            batch.Clear();
            _batch.Clear();
            var seq = _nextSeq;
            var prevHash = _prevHash;
            while (batch.Count < maxBatchEntries && reader.TryRead(out var pending))
            {
                byte[] line;
                string hash;
                try
                {
                    line = FormatLine(pending.Fields, seq, prevHash, out hash);
                }
                catch (Exception ex) when (ex is CanonicalJsonException or ArgumentException)
                {
                    // No canonical form, or a hash member added after the entry was queued: the caller's fault, so
                    // only this entry is refused.
                    pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.InvalidEntry));
                    continue;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Fail($"cannot build an audit entry: {ex.GetType().Name}");
                    pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.Failed));
                    CompleteFailed(batch);
                    return;
                }

                if (line.Length > MaxLineBytes)
                {
                    pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.InvalidEntry));
                    continue;
                }

                AddLine(line);
                batch.Add((pending, AuditAppendResult.Written(seq, hash)));
                seq++;
                prevHash = hash;
            }

            if (batch.Count == 0)
            {
                continue;
            }

            if (!await TryWriteBatchAsync())
            {
                CompleteFailed(batch);
                return;
            }

            _nextSeq = seq;
            _prevHash = prevHash;

            // Before the callers hear of it, so that a caller who sees its entry written also sees readiness updated.
            Interlocked.Increment(ref _batchesWritten);
            QueueStillFull();
            foreach (var (entry, result) in batch)
            {
                entry.Completion.TrySetResult(result);
            }
        }
    }

    private static void CompleteFailed(List<(PendingEntry Entry, AuditAppendResult Result)> batch)
    {
        foreach (var (entry, _) in batch)
        {
            entry.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.Failed));
        }
    }

    private byte[] FormatLine(JsonObject entry, long seq, string prevHash, out string hash)
    {
        entry[AuditFields.Version] = _formatVersion;
        entry[AuditFields.Seq] = seq;
        entry[AuditFields.Timestamp] = FormatTimestamp(_options.TimeProvider.GetUtcNow());
        entry[AuditFields.InstanceId] = _instanceId;
        entry[AuditFields.PrevHash] = prevHash;
        return EntryHash.WriteLine(entry, out hash);
    }

    private void AddLine(byte[] line)
    {
        _batch.Write(line);
        _batch.GetSpan(1)[0] = (byte)'\n';
        _batch.Advance(1);
    }

    // One write of whole lines, then a flush to the operating system; fsync batching is T12 (AUD-10). After a failure
    // the file may end in part of a line, so the writer stops writing (proposal 6).
    private async Task<bool> TryWriteBatchAsync()
    {
        try
        {
            await _log!.WriteAsync(_batch.WrittenMemory);
            await _log.FlushAsync();
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Fail($"cannot write to {_logPath}: {Describe(ex)}");
            return false;
        }
    }

    private static FileStream OpenLogFile(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.Append,
        Access = FileAccess.Write,
        Share = FileShare.Read,
        BufferSize = 0,
    });

    // Section 7.5. The mark is the batch count read before the append that found the queue full; with several such
    // appends the latest mark counts.
    private void MarkQueueFull(long batchesBefore)
    {
        bool started;
        lock (_gate)
        {
            started = !_queueFull;
            _queueFull = true;
            _queueFullMark = started ? batchesBefore : Math.Max(_queueFullMark, batchesBefore);
        }

        if (started)
        {
            Log(string.Create(
                CultureInfo.InvariantCulture,
                $"not ready: the audit queue is full ({_options.QueueCapacity} entries); appends are refused until there is room (AUD-9)"));
        }
    }

    // Section 7.5: true while the queue counts as full. It clears once a batch has been written since the mark and the
    // queue is below half full. Both the background task (after each write) and State check it: the last write may have
    // ended just before an append marked the queue full, and then only State would see that the queue has drained.
    private bool QueueStillFull()
    {
        lock (_gate)
        {
            if (!_queueFull)
            {
                return false;
            }

            if (Interlocked.Read(ref _batchesWritten) <= _queueFullMark || _queue.Reader.Count * 2L >= _options.QueueCapacity)
            {
                return true;
            }

            _queueFull = false;
        }

        Log("the audit queue is below half full again (AUD-9)");
        return false;
    }

    // Failed is final until the writer is disposed; Stopped is final.
    private void SetState(AuditWriterState next)
    {
        lock (_gate)
        {
            if (_state.Status is AuditWriterStatus.Stopped or AuditWriterStatus.Failed)
            {
                return;
            }

            _state = next;
        }
    }

    private void Fail(string reason)
    {
        lock (_gate)
        {
            if (_state.Status is not (AuditWriterStatus.Stopped or AuditWriterStatus.Failed))
            {
                _state = new AuditWriterState(AuditWriterStatus.Failed, reason);
            }
        }

        _queue.Writer.TryComplete();
        Log($"not ready: {reason}");
        _started.TrySetResult(_state);
    }

    private async Task CloseFilesAsync()
    {
        if (_log is not null)
        {
            try
            {
                await _log.DisposeAsync();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Log($"cannot close {_logPath}: {Describe(ex)}");
            }

            _log = null;
        }

        if (_lockFile is not null)
        {
            await _lockFile.DisposeAsync();
            _lockFile = null;
        }
    }

    // Reasons and operating log lines name files but never hold entry contents (AUD-11, AGENTS.md): a file system error
    // gives its message, which names the file and the cause; any other exception only its type.
    private static string Describe(Exception exception) =>
        exception is IOException or UnauthorizedAccessException ? exception.Message : exception.GetType().Name;

    private void Log(string message)
    {
        try
        {
            _options.Log.WriteLine(_logPrefix + message);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // The operating log is gone; the state still says why.
        }
    }

    private sealed class PendingEntry(JsonObject fields)
    {
        public JsonObject Fields { get; } = fields;

        public TaskCompletionSource<AuditAppendResult> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
