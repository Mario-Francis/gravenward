using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Gravenward.Audit.Canonical;
using Microsoft.Extensions.Logging;

namespace Gravenward.Audit.Writing;

/// <summary>
/// The one writer of an audit folder (AUD-8). Callers queue entries with <see cref="AppendAsync"/>; one background task
/// takes the lock and the owner record (AUD-13, section 7.5), recovers a partly written last line (AUD-12), opens or
/// continues the chain (AUD-5, AUD-6), writes <c>chain_start</c> on the first start and <c>gateway_start</c> on every
/// start, then writes queued entries in order, each with <c>v</c>, <c>seq</c>, <c>ts</c>, <c>instance_id</c>,
/// <c>prev_hash</c> and <c>hash</c> (section 7.3). It starts a new log file at the rotation size (AUD-7), forces
/// written entries to disk within a second (AUD-10), and after a write error is not ready until it has recovered
/// (AUD-9). Deny entries handed to <see cref="AppendDroppableAsync"/> are dropped and counted once the queue is 90% full, and the
/// count recorded in a <c>denies_dropped</c> entry (section 7.7). While it holds the folder it keeps the owner
/// record's heartbeat. Once the record shows that another gateway has taken the folder over it stops writing at once
/// and acts as a starting gateway: it lets go of the lock and takes it again, waits for the record, takes it over once
/// it has not changed for 30 seconds, and before it writes again reruns the startup checks from the last line on disk.
/// After a heartbeat so slow that a takeover could have been written over unseen, it writes nothing until it has taken
/// the record again as a takeover does. It never gives up on the lock or the record: one that is held elsewhere, or
/// cannot be read, opened or created just now, is tried again for as long as it takes, and an audit folder that is
/// gone or was replaced (removed or renamed while it runs, and perhaps created again) is taken again by taking the
/// lock and the record again, which creates the folder if it is not there. Every reopening of the chain, after a fault
/// or after taking the record again, applies the start rules to what is on disk, so a folder whose log files are gone
/// gets a new chain, as at a first start (deleted logs are detected by anchors, section 7.5), with an error line for
/// the chain that is gone; a folder that holds another chain than the one it had open, or its chain cut back to before
/// an entry it had forced to disk, keeps it not ready, to be read again at each retry. What the writer knows of its
/// chain changes only once the log file it reopened is open and checked.
/// </summary>
public sealed partial class AuditWriter : IAsyncDisposable
{
    /// <summary>Entries waiting to be written; one more is refused at once (AUD-9).</summary>
    public const int QueueCapacity = 10_000;

    /// <summary>
    /// The longest line the writer writes, without its LF. A restart reads the last line back, so this bounds what it
    /// reads.
    /// </summary>
    public const int MaxLineBytes = 1024 * 1024;

    /// <summary>The default rotation size in mebibytes (section 8).</summary>
    public const int DefaultRotateMegabytes = 100;

    /// <summary>The largest rotation size in mebibytes.</summary>
    public const int MaxRotateMegabytes = 10_240;

    /// <summary>A mebibyte: the unit of <c>GRAVENWARD_AUDIT_ROTATE_MB</c>.</summary>
    public const long BytesPerMegabyte = 1024 * 1024;

    internal const int DefaultMaxBatchEntries = 256;

    // A batch stops taking entries once this many bytes of lines are buffered; it always takes at least one.
    internal const int MaxBatchBytes = 1024 * 1024;

    // AUD-10: a written entry is forced to disk at most this long after it was written. The requirement fixes it.
    internal static readonly TimeSpan SyncInterval = TimeSpan.FromSeconds(1);

    internal static readonly TimeSpan DefaultRetryInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan DefaultWriteCheckInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan DefaultStopTimeout = TimeSpan.FromSeconds(10);

    // Section 7.5 fixes the heartbeat at 5 seconds and the wait for another gateway's record at 30.
    internal static readonly TimeSpan DefaultOwnerHeartbeatInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan DefaultOwnerStaleAfter = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan DefaultOwnerPollInterval = TimeSpan.FromSeconds(1);

    // Section 7.5: while a writer waits for or takes the owner record, a read, create or write of it that fails is
    // tried again at the next poll, for ever, as an SMB share can refuse an open for a moment (a reconnect, or a record
    // that a clean stop removed and the server has not let go of yet) or for longer (an outage of the share). The
    // writer logs once when one step (a read, a create or a write) fails this many times in a row, about 30 s at the
    // 1 s poll, the stale time, and once more when that step succeeds after that. Only a success of the same step
    // starts its count again, so a takeover's write that keeps failing is logged although the reads between its tries
    // work.
    internal const int OwnerErrorsBeforeLog = 30;

    // Section 7.5: a process that cannot get the lock retries every second and stays not ready, also when the folder or
    // the lock file cannot be created, opened, locked or checked just now (as on a cifs mount that reconnects: EIO,
    // ENOLCK, ENOTCONN). It logs once when this many fail in a row, about 30 s at the 1 s retry, and once more when the
    // lock can be tried again after that.
    internal const int LockErrorsBeforeLog = 30;

    private const int _formatVersion = 1;

    private readonly AuditWriterOptions _options;
    private readonly GuardedLogger _logger;
    private readonly string _folder;
    private readonly string _ownerPath;
    private readonly string _lockPath;
    private readonly Guid _bootId;
    private readonly long _rotateBytes;
    private readonly Channel<PendingEntry> _queue;
    private readonly CancellationTokenSource _stopping = new();
    private readonly TaskCompletionSource<AuditWriterState> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Lock _gate = new();
    private readonly ArrayBufferWriter<byte> _batch = new();
    private readonly AuditWriterState _queueFullState;

    // Section 7.7: a droppable append is dropped once the queue holds this many entries, 90% of its capacity.
    private readonly int _dropThreshold;

    // Used only by the background task: the entries taken for the batch being written, the ones of them whose lines are
    // in _batch, and the writer's own entries (start and recovery) to write before any queued one.
    private readonly List<PendingEntry> _inHand = [];
    private readonly List<(PendingEntry Entry, AuditAppendResult Result)> _buffered = [];
    private readonly Queue<PendingEntry> _own = new();

    // AUD-12, used only by the background task: partly written lines already moved aside whose chain_recovered entries
    // are not written yet. The bytes are gone from the log file once moved, so a retry after a failed write cannot find
    // them again; these are written by the next recovery, in the order the moves were made.
    private readonly List<MovedPartial> _recovered = [];

    // Section 7.6, used only by the background task: fsyncs that failed in this run, and how many of them a written
    // chain_recovered with reason fsync_failed covers. While more have failed than are covered, the next recovery writes
    // one such entry, however many failed meanwhile; one that is not written stays owed, as a partial move does, until
    // a new chain replaces the chain whose log files are gone, which takes none of them over (CommitChain).
    private long _fsyncFailures;
    private long _fsyncFailuresRecorded;

    // Section 7.6: the seq of the last complete entry in the folder when the writer first read it, or null when it held
    // none (an empty folder or an unfinished first start). Set by the first opening of the chain that gets as far as
    // the open log file, and again by each one that opens a new chain (CommitChain), as the last complete entry of that
    // chain then on disk.
    private bool _folderRead;
    private long? _lastSeqAtStart;

    private volatile AuditWriterState _state = AuditWriterState.NotStarted;
    private volatile AuditSyncPoint? _lastSynced;

    // This run's gateway_start, or -1 until it is written; read without the lock.
    private long _gatewayStartSeq = -1;
    private Task? _run;
    private bool _disposing;

    // Section 7.5, under _gate: set when an append finds the queue full; cleared once a batch counted after that append
    // began has been written and the queue is below half full.
    private bool _queueFull;
    private long _queueFullMark;

    // Batches written; AppendAsync reads it without the lock.
    private long _batchesWritten;

    // OPS-3, under _gate: set by AppendLastAsync. Every append after it is refused, so nothing follows the last entry.
    private bool _closing;

    // Section 7.7: droppable entries dropped in this run, raised under _gate; and, used only by the background task, how
    // many of them a written denies_dropped entry covers, and whether the last entry has been taken, after which the
    // writer writes nothing of its own.
    private long _deniesDropped;
    private long _deniesDroppedRecorded;
    private bool _lastTaken;

    // Section 7.5, used only by the background task, and by DisposeAsync once that task has ended: the owner record as
    // this writer last wrote it, while it holds the folder or has written its record to take it over, and null once it
    // has lost it or let it go; the record it tried to write when that write failed, which a read back may find; its
    // counter; the TimeProvider timestamp of the last heartbeat tried; and whether a heartbeat was so slow that it may
    // have written over another gateway's takeover, so that the writer must take the record again before it writes.
    private byte[]? _ownerRecord;
    private byte[]? _ownerRecordTried;
    private long _ownerCounter;
    private long _lastHeartbeatAt;
    private bool _ownerUnsure;

    // Section 7.5: how many times this writer has stopped writing because another gateway's record was there
    // (LoseOwner), or has opened a new chain in place of the one it wrote (CommitChain). Raised after the state shows
    // it, or while the state is not ready, and read by an append before it reads the state, so that an entry queued by
    // an append that still saw the writer ready carries the count from before; the background task never writes such
    // an entry (TryTake), so none lands in another chain than the one the append saw ready. And, used only by the
    // background task, whether the chain is to be opened as at a start, gateway_start included, because the writer has
    // taken the record again after stopping (RejoinAsync).
    private long _fences;
    private bool _rejoining;

    // Section 7.5, used only by the background task: whether the writer has taken the record again after a heartbeat
    // so slow that another gateway may have taken the folder over and written to the chain unseen (RetakeOwnerAsync),
    // until a reopening has succeeded; that reopening writes gateway_start unless the last line on disk is still this
    // writer's own (OpenChainAsync).
    private bool _retaken;

    // Used only by the background task: the last line this writer wrote, in whichever chain. Unlike _lastWritten it is
    // kept when a failed fsync leaves that line's place on disk unknown and when the writer forgets the chain
    // (RejoinAsync), so that a reopening can tell whether the last line on disk is its own, and whether the chain it
    // had open held an entry of its own when that chain's log files are gone (ReadChainChange).
    private AuditSyncPoint? _ownLast;

    // Used only by the background task: the chain the writer has open, as AuditSyncPoint.Generation counts it, or -1
    // before it has opened one, and its instance_id (kept when the writer forgets the chain, RejoinAsync), which a
    // reopening compares with the chain it finds (ReadChainChange). An opening that starts a new chain raises it
    // (CommitChain), so that a new chain that kept the instance_id of the one that is gone (an unfinished first start)
    // is still told apart from it (FsyncFailedEntry, and the anchor service).
    private long _chainGeneration = -1;
    private string? _chainInstanceId;

    // Section 7.5, used only by the background task: a step found the audit folder itself gone (removed, or renamed,
    // while the writer ran), or the lock file at its path another file (the folder replaced). The retry then lets the
    // lock and the record go and takes both again, which creates the folder if it is not there (RetryAsync), as
    // nothing in a folder that is gone can be tried again. And whether audit_folder_gone has been logged since the
    // chain was last open, so that it is logged once a streak.
    private bool _folderGone;
    private bool _folderGoneLogged;

    // Used only by the background task, and by DisposeAsync once that task has ended. And, section 7.5, the device and
    // inode of the lock file, where the write check can compare them with the file at the lock's path (Linux), and null
    // where it only looks for the file there (HeldLockIdentity).
    private FileStream? _lockFile;
    private FileIdentity? _lockIdentity;
    private Stream? _log;
    private string _logPath = string.Empty;
    private int _logNumber;
    private long _logSize;

    // Whether the log file, with the lines in _batch, holds an entry other than its own first file_rotated (AUD-7).
    private bool _logHasEntries;

    // The file before, while the log file still needs its file_rotated entry (AUD-7).
    private string? _rotatedFrom;

    private string _instanceId = string.Empty;

    // The chain after the last line written, and after the last line in _batch.
    private long _nextSeq;
    private string _prevHash = EntryHash.ZeroHash;
    private long _bufferSeq;
    private string _bufferPrevHash = EntryHash.ZeroHash;
    private string _bufferLastTimestamp = string.Empty;

    // AUD-10: the last line written, whether it may not be on disk yet, and TimeProvider timestamps of the last sync and
    // the last write check.
    private AuditSyncPoint? _lastWritten;
    private bool _unsynced;
    private long _lastSyncAt;
    private long _lastWriteCheckAt;

    private Phase _phase;

    // Whether gateway_start has been written in the chain the writer has open (AUD-5); a new chain that replaces one
    // whose log files are gone has not had its own yet (CommitChain).
    private bool _startWritten;
    private bool _faultLogged;
    private bool _folderSyncFailureLogged;

    public AuditWriter(AuditWriterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Folder);
        ArgumentNullException.ThrowIfNull(options.GatewayStart);
        ArgumentNullException.ThrowIfNull(options.TimeProvider);
        ArgumentNullException.ThrowIfNull(options.Logger);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.RotateMegabytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(options.RotateMegabytes, MaxRotateMegabytes);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.QueueCapacity, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxBatchEntries, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.RotateBytes ?? 1, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.RetryInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.WriteCheckInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.StopTimeout, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.OwnerHeartbeatInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.OwnerPollInterval, TimeSpan.Zero);

        // A live holder leaves its record unchanged for at most about two intervals (a takeover's or a retake's wait),
        // so another gateway must wait longer than that, with room to spare, before it finds the record stale.
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.OwnerStaleAfter, options.OwnerHeartbeatInterval * 3);
        _options = options;
        _logger = new GuardedLogger(options.Logger);
        _folder = Path.GetFullPath(options.Folder);
        _ownerPath = Path.Combine(_folder, AuditFolder.OwnerFileName);
        _lockPath = Path.Combine(_folder, AuditFolder.LockFileName);
        _bootId = options.BootId ?? Guid.NewGuid();
        _rotateBytes = options.RotateBytes ?? options.RotateMegabytes * BytesPerMegabyte;
        _queueFullState = new AuditWriterState(
            AuditWriterStatus.Ready,
            string.Create(
                CultureInfo.InvariantCulture,
                $"the audit queue became full ({options.QueueCapacity} entries); not ready until a write succeeds and the queue is below half full (AUD-9)"),
            QueueFull: true);
        _dropThreshold = Math.Max(1, options.QueueCapacity * 9 / 10);
        _queue = Channel.CreateBounded<PendingEntry>(new BoundedChannelOptions(options.QueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    private enum Phase
    {
        Ready,
        Faulted,

        // Section 7.5: another gateway's record was found; nothing is written until the record is taken again.
        Fenced,
        Done,
    }

    private enum WaitResult
    {
        Entries,
        TimedOut,
        Closed,
    }

    /// <summary>The full path of the audit folder.</summary>
    public string Folder => _folder;

    /// <summary>This writer's boot ID in the owner record (section 7.5), new for each writer.</summary>
    internal Guid BootId => _bootId;

    /// <summary>A log file that would grow past this many bytes is closed and the next one started (AUD-7).</summary>
    public long RotateBytes => _rotateBytes;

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
    /// The newest entry forced to disk (AUD-10), the only kind an anchor may name (ANC-6); null until the first sync.
    /// Entries are synced together within a second of being written, at a rotation and when the writer stops.
    /// </summary>
    public AuditSyncPoint? LastSynced => _lastSynced;

    /// <summary>
    /// The <c>seq</c> of this run's <c>gateway_start</c> once it is written, or null before; the latest one after the
    /// writer has taken the owner record again (section 7.5). It goes back to null when the writer finds that the chain
    /// it wrote is gone and opens a new one in its place, until that chain's own <c>gateway_start</c> is written
    /// (AUD-5). The startup anchor waits until <see cref="LastSynced"/> has reached it (ANC-1, ANC-6).
    /// </summary>
    public long? GatewayStartSeq => Interlocked.Read(ref _gatewayStartSeq) is var seq and >= 0 ? seq : null;

    /// <summary>
    /// How many entries <see cref="AppendDroppableAsync"/> has dropped since the writer was made (section 7.7), for the
    /// metric of dropped entries (TEL-2).
    /// </summary>
    public long DeniesDropped => Interlocked.Read(ref _deniesDropped);

    /// <summary>Entries queued and not yet taken for writing, for the audit queue length metric (TEL-2).</summary>
    public int QueueLength => _queue.Reader.Count;

    /// <summary>
    /// Completes when the start has ended: ready, faulted (and trying again), failed, or stopped by
    /// <see cref="DisposeAsync"/>. It does not complete while the writer waits for the lock or the owner record.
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
    /// It does not wait for the line to be forced to disk (AUD-10). <paramref name="entryFields"/> holds <c>type</c> and
    /// the fields of that type; the writer adds the common fields to it, so the caller hands it over and must not change
    /// it afterwards. A member with no value is left out, never null. Cancelling stops the wait only: an entry already
    /// queued is still written.
    /// </summary>
    /// <exception cref="ArgumentException">A reserved field is present, or <c>type</c> is missing or not a string.</exception>
    public ValueTask<AuditAppendResult> AppendAsync(JsonObject entryFields, CancellationToken cancellationToken) =>
        AppendCoreAsync(entryFields, droppable: false, cancellationToken);

    /// <summary>
    /// <see cref="AppendAsync"/> for an entry that may be dropped: the decision entry of a deny (section 7.7). Once the
    /// queue holds 90% of its capacity the entry is not queued but counted, and answered
    /// <see cref="AuditAppendStatus.Dropped"/> at once. A drop never marks the queue full (section 7.5), so denies cannot
    /// crowd out allowed requests. Once the queue is below 90% again, the writer records how many were dropped in one
    /// <c>denies_dropped</c> entry with <c>count</c>, before any last entry (<see cref="AppendLastAsync"/>).
    /// </summary>
    /// <exception cref="ArgumentException">As for <see cref="AppendAsync"/>.</exception>
    public ValueTask<AuditAppendResult> AppendDroppableAsync(JsonObject entryFields, CancellationToken cancellationToken) =>
        AppendCoreAsync(entryFields, droppable: true, cancellationToken);

    private async ValueTask<AuditAppendResult> AppendCoreAsync(JsonObject entryFields, bool droppable, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entryFields);
        CheckFields(entryFields);
        cancellationToken.ThrowIfCancellationRequested();

        // Once the last entry was asked for, every append is Stopped, whatever state the writer is in.
        if (Volatile.Read(ref _closing))
        {
            return AuditAppendResult.NotWritten(AuditAppendStatus.Stopped);
        }

        // Before the state (section 7.5): an append that sees the writer ready reads the count from before any fence
        // that the state does not show yet, so the background task knows its entry and never writes it after the fence.
        var fence = Interlocked.Read(ref _fences);
        var state = _state;
        if (state.Status != AuditWriterStatus.Ready)
        {
            return AuditAppendResult.NotWritten(NotWrittenStatus(state));
        }

        if (_options.AfterAppendSawReady is { } sawReady)
        {
            await sawReady();
        }

        // Read before the queue is tried, so that only a batch written after this point can end a full queue.
        var batchesBefore = Interlocked.Read(ref _batchesWritten);
        var pending = new PendingEntry(entryFields, fence);
        bool queued;

        // Under the lock, so that an append either comes before the last entry in the queue or is refused, and so that
        // the background task sees every drop counted while the queue still holds the entries that caused it.
        lock (_gate)
        {
            if (_closing)
            {
                return AuditAppendResult.NotWritten(AuditAppendStatus.Stopped);
            }

            queued = !(droppable && _queue.Reader.Count >= _dropThreshold) && _queue.Writer.TryWrite(pending);
            if (!queued && droppable && _state.Status == AuditWriterStatus.Ready)
            {
                Interlocked.Increment(ref _deniesDropped);
                return AuditAppendResult.NotWritten(AuditAppendStatus.Dropped);
            }
        }

        if (!queued)
        {
            // Either the queue is full, or the writer failed or stopped and closed the queue.
            state = _state;
            if (droppable || state.Status != AuditWriterStatus.Ready)
            {
                return AuditAppendResult.NotWritten(NotWrittenStatus(state));
            }

            MarkQueueFull(batchesBefore);
            return AuditAppendResult.NotWritten(AuditAppendStatus.QueueFull);
        }

        return await pending.Completion.Task.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Queues the writer's last entry, such as <c>gateway_stop</c> (OPS-3), after every entry already queued, and
    /// completes as <see cref="AppendAsync"/> does. From the moment it is called every other append, and a second call,
    /// is answered <see cref="AuditAppendStatus.Stopped"/>, so no entry can follow it in the log, even one queued while
    /// <see cref="DisposeAsync"/> waits for a write that hangs. A full queue is waited on rather than refused, as it only
    /// drains from then on. A writer that is not ready answers as it would an append, and still refuses the rest: one
    /// that has stopped writing because another gateway took the folder over (section 7.5) answers
    /// <see cref="AuditAppendStatus.NotReady"/>, and does not take the record again once this has been called.
    /// </summary>
    /// <exception cref="ArgumentException">As for <see cref="AppendAsync"/>.</exception>
    public async ValueTask<AuditAppendResult> AppendLastAsync(JsonObject entryFields, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entryFields);
        CheckFields(entryFields);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (_closing)
            {
                return AuditAppendResult.NotWritten(AuditAppendStatus.Stopped);
            }

            _closing = true;
        }

        // As in AppendCoreAsync: a writer that has stopped writing because another gateway took the folder over never
        // writes the last entry, unless it has taken the record again and is ready before this call.
        var fence = Interlocked.Read(ref _fences);
        var state = _state;
        if (state.Status != AuditWriterStatus.Ready)
        {
            return AuditAppendResult.NotWritten(NotWrittenStatus(state));
        }

        var pending = new PendingEntry(entryFields, fence, isLast: true);
        try
        {
            await _queue.Writer.WriteAsync(pending, cancellationToken);
        }
        catch (ChannelClosedException)
        {
            // The writer failed or was disposed meanwhile.
            return AuditAppendResult.NotWritten(NotWrittenStatus(_state));
        }

        return await pending.Completion.Task.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Writes the entries already queued, forces them to disk, then closes the log file, removes the owner record
    /// while it is still this writer's (section 7.5), so that the next start need not wait for it, and releases the
    /// lock. A writer still waiting for the lock or the owner record stops waiting, also one that stopped writing
    /// because another gateway took the folder over, and a faulted one stops trying again. A write that hangs is waited
    /// for only so long (10 seconds); the files are then closed once it ends. Calling it again waits for the first
    /// call.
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

        var ended = false;
        try
        {
            _queue.Writer.TryComplete();
            await _stopping.CancelAsync();
            try
            {
                await run.WaitAsync(_options.StopTimeout, _options.TimeProvider);
                ended = true;
            }
            catch (TimeoutException)
            {
                // OPS-3: a hung write must not hold up the shutdown for ever.
                LogStopWaitEnded(_logger, _options.StopTimeout.TotalSeconds, _logPath);
                _ = run.ContinueWith(_ => CloseFilesAsync(), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default)
                    .Unwrap();
            }
        }
        finally
        {
            if (ended)
            {
                await CloseFilesAsync();
                _stopping.Dispose();
            }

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
        AuditWriterStatus.Failed or AuditWriterStatus.Faulted => AuditAppendStatus.Failed,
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
            if (await TakeFolderAsync(rejoining: false, lockHeld: false))
            {
                // Section 7.5: a heartbeat at once, so that the heartbeat's interval counts from here and not from the
                // record's last write, and the time OpenChainAsync takes never counts against the new holder.
                if (KeepOwner(force: true))
                {
                    await OpenChainAsync();
                }

                while (_phase != Phase.Done)
                {
                    switch (_phase)
                    {
                        case Phase.Ready:
                            await WriteQueuedAsync();
                            break;
                        case Phase.Fenced:
                            await RejoinAsync();
                            break;
                        default:
                            await RetryAsync();
                            break;
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_stopping.IsCancellationRequested)
        {
            // Stopped by DisposeAsync while waiting for the lock or the owner record; nothing is in hand then.
            AnswerInHand();
        }
        catch (Exception ex)
        {
            // Any other cancellation too: only DisposeAsync stops the writer. A fault nobody expected is not tried again.
            Fail(Unexpected(ex));
            AnswerInHand();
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

    // Nothing in the folder is read or written before the lock is held (proposal 3). Section 7.5: a process that cannot
    // get the lock retries every second and stays not ready (WaitingForLock), whether the lock is held elsewhere or the
    // folder, the lock file or the check of the lock fails with a file system error (an SMB reconnect can answer EIO,
    // ENOLCK or ENOTCONN for a while, and a folder can be unreadable for a time). A lock taken before a check that
    // failed is let go and taken again. Such errors never fail the writer: it logs once when LockErrorsBeforeLog come
    // in a row and once when the lock can be tried again after that. Only a lock that the file system does not enforce
    // fails it for good (LockIsEnforced), as that never changes while the gateway runs. A stop ends the wait.
    private async Task<bool> TakeLockAsync(CancellationToken cancellationToken)
    {
        var lockPath = _lockPath;
        var heldElsewhere = new AuditWriterState(
            AuditWriterStatus.WaitingForLock, $"the audit lock on {lockPath} is held elsewhere");
        var heldLogged = false;
        var errors = 0;
        while (true)
        {
            var what = $"cannot create the audit folder {_folder}";
            var opening = false;
            try
            {
                CreateFolder();
                what = $"cannot open the lock file {lockPath}";
                opening = true;
                _lockFile = OpenLock(lockPath);
                opening = false;
                what = $"cannot check the lock on {lockPath}";
                var enforced = LockIsEnforced(lockPath);
                LockWorked(ref errors);
                if (!enforced)
                {
                    Fail($"the file system does not enforce the audit lock on {lockPath} (AUD-13)");
                    return false;
                }

                _lockIdentity = HeldLockIdentity();
                break;
            }
            catch (IOException ex) when (opening && AuditLock.IsHeldElsewhere(ex))
            {
                LockWorked(ref errors);
                ShowWaiting(heldElsewhere);
                if (!heldLogged)
                {
                    heldLogged = true;
                    LogLockHeldElsewhere(_logger, lockPath);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await ReleaseLockAsync();
                LockFailed(what, ex, ref errors);
            }
            catch (Exception ex)
            {
                // Not a file system error: nothing to wait for.
                Fail($"{what}: {Describe(ex)}");
                return false;
            }

            await Task.Delay(_options.LockRetryInterval, _options.TimeProvider, cancellationToken);
        }

        // Disposed while the lock was being taken: let it go and write nothing.
        if (IsStopping)
        {
            await ReleaseLockAsync();
            return false;
        }

        if (heldLogged)
        {
            LogLockTaken(_logger, lockPath);
        }

        return true;
    }

    // AUD-13 fails closed. The lock is held per open file, so a second open in this process must be refused just as
    // another holder's would be (on Linux with EWOULDBLOCK on a local file system and EACCES on cifs, see AuditLock).
    // Where it is not, the file system does not enforce the lock (or, outside Linux, file locking is turned off, as with
    // DOTNET_SYSTEM_IO_DISABLEFILELOCKING) and a second writer could share the folder, so the writer does not start.
    // Any other error of the second open is thrown, and the caller tries again.
    private bool LockIsEnforced(string lockPath)
    {
        FileStream probe;
        try
        {
            probe = OpenLock(lockPath);
        }
        catch (IOException ex) when (AuditLock.IsHeldElsewhere(ex))
        {
            return true;
        }

        try
        {
            probe.Dispose();
        }
        catch (Exception)
        {
            // The lock is not enforced either way.
        }

        return false;
    }

    // Section 7.5, while the writer waits for the lock: one more failure in a row. It stays not ready and tries again;
    // it logs once when the count reaches LockErrorsBeforeLog.
    private void LockFailed(string what, Exception exception, ref int errors)
    {
        if (errors < int.MaxValue)
        {
            errors++;
        }

        var problem = Describe(exception);
        ShowWaiting(new AuditWriterState(
            AuditWriterStatus.WaitingForLock, $"{what}: {problem}; trying again (AUD-13)"));
        if (errors == LockErrorsBeforeLog && _logger.IsEnabled(LogLevel.Warning))
        {
            LogLockFailed(_logger, what, errors, problem, _options.LockRetryInterval.TotalSeconds);
        }
    }

    // The folder and the lock file could be used: the lock was taken, or found held elsewhere. The failures in a row
    // end, and their log is followed by one that says so.
    private void LockWorked(ref int errors)
    {
        if (errors >= LockErrorsBeforeLog && _logger.IsEnabled(LogLevel.Information))
        {
            LogLockRecovered(_logger, _folder, errors);
        }

        errors = 0;
    }

    // Read and searched by its owner and group only (0750, less the umask); folders created on its path may get the
    // default mode. On a cifs mount the mount's dir_mode applies instead. A folder that is there is left as it is.
    private void CreateFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_folder);
        }
        else
        {
            Directory.CreateDirectory(
                _folder,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
        }
    }

    // Section 7.5: the device and inode of the lock file just taken, where they can be read and the file at the lock's
    // path reads the same now; otherwise null (not Linux, no statx, or a file system whose numbers differ between an
    // open file and its path), and the write check then only looks for the file at the path (LockFileReplaced).
    private FileIdentity? HeldLockIdentity()
    {
        if (_lockFile is not { } lockFile || AuditLock.IdentityOf(lockFile) is not { } held)
        {
            return null;
        }

        return AuditLock.IdentityOf(_lockPath, out _) == held ? held : null;
    }

    private FileStream OpenLock(string path) => _options.OpenLock is { } open ? open(path) : AuditLock.Open(path);

    private Stream OpenLog(string path) => _options.OpenLog is { } open ? open(path) : OpenLogFile(path);

    private async Task ReleaseLockAsync()
    {
        _lockIdentity = null;
        if (_lockFile is { } lockFile)
        {
            _lockFile = null;
            await lockFile.DisposeAsync();
        }
    }

    // The owner record goes before the lock, so that no gateway on this host can take the folder between the two.
    private async Task ReleaseFolderAsync()
    {
        ReleaseOwnerRecord();
        await ReleaseLockAsync();
    }

    // AUD-13, section 7.5: the lock, unless the caller still holds it, and then the owner record. When the audit folder
    // turns out to be gone while the writer waits for the record, the lock (held on a file that is gone with it) is let
    // go, and after a poll interval both are taken again, which creates the folder. False when the writer must not go
    // on: it failed for good, or is stopping (TakeLockAsync).
    private async Task<bool> TakeFolderAsync(bool rejoining, bool lockHeld)
    {
        while (true)
        {
            if (!lockHeld && !await TakeLockAsync(_stopping.Token))
            {
                return false;
            }

            if (await TakeOwnershipAsync(rejoining, _stopping.Token))
            {
                return true;
            }

            lockHeld = false;
            await ReleaseLockAsync();
            FolderGone();
            await Task.Delay(_options.OwnerPollInterval, _options.TimeProvider, _stopping.Token);
        }
    }

    // AUD-13, section 7.5: the owner record, once the lock is held and before anything else in the folder is read, and
    // again after the writer has stopped writing because another gateway took the folder over (rejoining). With no
    // record the writer creates its own, which only one gateway can do, and goes on at once: a first start, or a start
    // after a clean stop, which removes the record. Another gateway's record, or bytes that are not a record, are read
    // every poll interval, and the folder is taken over only once they have not changed for the stale time by this
    // writer's own clock: it writes its own record over them, waits two heartbeat intervals and reads the record back,
    // and goes on only if it is still its own; otherwise it watches the record again. No clock is compared across
    // hosts. A read, create or write that fails is tried again at the next poll, and the watch starts over from the
    // next good read, so a time when the record could not be read never counts toward the stale time. It never gives
    // up: only a stop ends the wait, or, for a rejoining writer, the last entry asked for. Queued entries are answered
    // as not ready at each poll. False when the audit folder itself is gone (removed or renamed meanwhile): nothing in
    // it can be tried again, so the caller lets the lock go and takes it again, which creates the folder
    // (TakeFolderAsync).
    //
    // A record with this writer's boot ID is its own at a start (a boot ID is new for each writer, so only a test finds
    // one). A rejoining writer counts it as its own only once its takeover in this wait has written it: bytes of its
    // own from before it stopped writing, such as a heartbeat whose write reached the share late, may lie over another
    // gateway's takeover, so they are watched as any other record is.
    private async Task<bool> TakeOwnershipAsync(bool rejoining, CancellationToken cancellationToken)
    {
        var time = _options.TimeProvider;
        var takeoverWait = _options.OwnerHeartbeatInterval * 2;
        byte[]? seen = null;
        var seenAt = 0L;
        var waited = false;
        var foreignLogged = false;
        var ownLogged = false;
        var errors = new OwnerStepErrors();

        // When this writer last wrote, or tried to write, its record over another's: its own record found later counts
        // only once the takeover's wait has passed since then, as a write that failed may still have reached the file.
        long? wroteAt = null;
        while (true)
        {
            AnswerQueued();

            // A rejoining writer whose gateway has begun to stop takes nothing more (RejoinAsync).
            if (rejoining && Volatile.Read(ref _closing))
            {
                return true;
            }

            byte[]? found;
            var step = AuditOwnerOperation.Read;
            try
            {
                found = ReadOwner();
                OwnerRecordWorked(step, errors);
                if (found is null)
                {
                    step = AuditOwnerOperation.Create;
                    var record = AuditOwnerRecord.Format(_bootId, 0);
                    var created = CreateOwner(record);
                    OwnerRecordWorked(step, errors);
                    if (created)
                    {
                        HoldOwner(record, 0);
                        LogOwnerTakenAfterWait(waited);
                        return true;
                    }

                    // Another gateway created it meanwhile, or a removed record is not gone from the share yet: read it
                    // at the next poll.
                    seen = null;
                    await Task.Delay(_options.OwnerPollInterval, time, cancellationToken);
                    continue;
                }
            }
            catch (DirectoryNotFoundException)
            {
                return false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                OwnerRecordFailed(ex, step, errors);
                seen = null;
                await Task.Delay(_options.OwnerPollInterval, time, cancellationToken);
                continue;
            }

            var parsed = AuditOwnerRecord.TryParse(found, out var bootId, out var counter);
            if (parsed && bootId == _bootId && (wroteAt is not null || !rejoining))
            {
                if (wroteAt is not { } at || time.GetElapsedTime(at) >= takeoverWait)
                {
                    HoldOwner(found, counter);
                    LogOwnerTakenAfterWait(waited || wroteAt is not null);
                    return true;
                }

                await Task.Delay(_options.OwnerPollInterval, time, cancellationToken);
                continue;
            }

            // Not this writer's: a stop must leave it. A rejoining writer's own bytes from before it stopped writing
            // are watched as another gateway's are, and said to be its own.
            _ownerRecord = null;
            wroteAt = null;
            waited = true;
            if (parsed && bootId == _bootId)
            {
                ShowWaiting(new AuditWriterState(
                    AuditWriterStatus.WaitingForOwner,
                    $"the owner record {_ownerPath} holds this gateway's own record from before it stopped writing, "
                        + "which may lie over another gateway's takeover (AUD-13)"));
                if (!ownLogged)
                {
                    ownLogged = true;
                    if (_logger.IsEnabled(LogLevel.Warning))
                    {
                        LogOwnRecordFromBefore(_logger, _ownerPath, _bootId, _options.OwnerStaleAfter.TotalSeconds);
                    }
                }
            }
            else
            {
                ShowWaiting(new AuditWriterState(
                    AuditWriterStatus.WaitingForOwner,
                    $"the owner record {_ownerPath} holds another gateway's record (AUD-13)"));
                if (!foreignLogged)
                {
                    foreignLogged = true;
                    if (_logger.IsEnabled(LogLevel.Warning))
                    {
                        LogOwnerHeldElsewhere(
                            _logger, _ownerPath, Holder(found), _bootId, _options.OwnerStaleAfter.TotalSeconds);
                    }
                }
            }

            // Raw bytes: any change, a cut record included, shows that someone is writing it.
            if (seen is null || !found.AsSpan().SequenceEqual(seen))
            {
                seen = found;
                seenAt = time.GetTimestamp();
            }
            else if (time.GetElapsedTime(seenAt) >= _options.OwnerStaleAfter)
            {
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    LogOwnerStale(
                        _logger, _ownerPath, _options.OwnerStaleAfter.TotalSeconds, takeoverWait.TotalSeconds);
                }

                var mine = AuditOwnerRecord.Format(_bootId, 0);
                byte[]? back;
                step = AuditOwnerOperation.Write;
                try
                {
                    // Before the write: one that fails may still reach the file, and a stop then removes it.
                    _ownerRecord = mine;
                    wroteAt = time.GetTimestamp();
                    WriteOwner(mine);
                    OwnerRecordWorked(step, errors);
                    await Task.Delay(takeoverWait, time, cancellationToken);
                    step = AuditOwnerOperation.Read;
                    back = ReadOwner();
                }
                catch (DirectoryNotFoundException)
                {
                    _ownerRecord = null;
                    return false;
                }
                catch (FileNotFoundException)
                {
                    // Removed meanwhile, by a clean stop: create it.
                    OwnerRecordWorked(step, errors);
                    _ownerRecord = null;
                    wroteAt = null;
                    seen = null;
                    continue;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // The record may be this writer's now: the next good read says, once the wait has passed.
                    OwnerRecordFailed(ex, step, errors);
                    seen = null;
                    await Task.Delay(_options.OwnerPollInterval, time, cancellationToken);
                    continue;
                }

                OwnerRecordWorked(step, errors);
                if (back is not null && back.AsSpan().SequenceEqual(mine))
                {
                    HoldOwner(mine, 0);
                    LogOwnerTaken(_logger, _ownerPath);
                    return true;
                }

                // Another gateway wrote it meanwhile, or removed it: start over, from what is there now.
                _ownerRecord = null;
                wroteAt = null;
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    LogOwnerTakeoverLost(_logger, _ownerPath, Holder(back));
                }

                seen = back;
                seenAt = time.GetTimestamp();
                continue;
            }

            await Task.Delay(_options.OwnerPollInterval, time, cancellationToken);
        }
    }

    // Section 7.5, while the writer waits for or takes the record: one more failure in a row of that step. The writer
    // stays not ready and tries again; it logs once when the step's count reaches OwnerErrorsBeforeLog.
    private void OwnerRecordFailed(Exception exception, AuditOwnerOperation step, OwnerStepErrors errors)
    {
        var count = errors.Failed(step);
        var problem = Describe(exception);
        ShowWaiting(new AuditWriterState(
            AuditWriterStatus.WaitingForOwner,
            $"cannot read or write the owner record {_ownerPath}: {problem}; trying again (AUD-13)"));
        if (count == OwnerErrorsBeforeLog && _logger.IsEnabled(LogLevel.Warning))
        {
            LogOwnerRecordFailed(_logger, _ownerPath, count, problem, _options.OwnerPollInterval.TotalSeconds);
        }
    }

    // A read, create or write of the record that succeeded: that step's failures in a row end, and their log is
    // followed by one that says so.
    private void OwnerRecordWorked(AuditOwnerOperation step, OwnerStepErrors errors)
    {
        var count = errors.Worked(step);
        if (count >= OwnerErrorsBeforeLog && _logger.IsEnabled(LogLevel.Information))
        {
            LogOwnerRecordRecovered(_logger, _ownerPath, count);
        }
    }

    // Sets a waiting state only when it says something new, as the wait loop runs every poll interval.
    private void ShowWaiting(AuditWriterState waiting)
    {
        var state = _state;
        if (state.Status != waiting.Status || !string.Equals(state.Reason, waiting.Reason, StringComparison.Ordinal))
        {
            SetState(waiting);
        }
    }

    // For the operating log: whose record the bytes are. Boot IDs are not secret.
    private static string Holder(byte[]? record)
    {
        if (record is null)
        {
            return "no record";
        }

        return AuditOwnerRecord.TryParse(record, out var bootId, out _)
            ? "boot ID " + bootId.ToString("D", CultureInfo.InvariantCulture)
            : "bytes that are not a record";
    }

    // The heartbeat that follows at once (RunAsync) reads it back and writes it with the counter one higher.
    private void HoldOwner(byte[] record, long counter)
    {
        _ownerRecord = record;
        _ownerRecordTried = null;
        _ownerCounter = counter;
    }

    private void LogOwnerTakenAfterWait(bool waited)
    {
        if (waited)
        {
            LogOwnerTaken(_logger, _ownerPath);
        }
    }

    private void BeforeOwnerRecord(AuditOwnerOperation operation) => _options.BeforeOwnerRecord?.Invoke(operation);

    private byte[]? ReadOwner()
    {
        BeforeOwnerRecord(AuditOwnerOperation.Read);
        return AuditOwnerRecord.Read(_ownerPath);
    }

    private bool CreateOwner(byte[] record)
    {
        BeforeOwnerRecord(AuditOwnerOperation.Create);
        return AuditOwnerRecord.TryCreate(_folder, _ownerPath, record, SyncFolder);
    }

    private void WriteOwner(byte[] record)
    {
        BeforeOwnerRecord(AuditOwnerOperation.Write);
        AuditOwnerRecord.Write(_ownerPath, record);
    }

    private TimeSpan TimeToHeartbeat() =>
        _options.OwnerHeartbeatInterval - _options.TimeProvider.GetElapsedTime(_lastHeartbeatAt);

    // Section 7.5, the heartbeat, once an interval has passed since the last one, or now when forced: the record is
    // read back first. Another gateway's record, bytes that are not this writer's record, or no record at all mean
    // that another gateway may have taken the folder over: the writer stops writing at once (LoseOwner) and then acts
    // as a starting gateway (RejoinAsync). Otherwise it writes the record with its counter one higher and forces it to
    // disk. A read or write that fails faults the writer, which tries again as after any fault, heartbeat first, or,
    // when the audit folder itself is gone, takes the folder again (RetryAsync). False when the writer must not write.
    //
    // A takeover writes its record, waits two intervals and reads it back. So this heartbeat can write over a takeover
    // unseen only if its write lands more than two intervals after its own read back: the takeover read back before
    // that write and found its record, and the next heartbeat here finds this writer's record again. A heartbeat that
    // takes one interval or more from before its read to after its forced write (a process paused between the two, or
    // a share that stalled) is therefore treated as one that may have: the writer is faulted, not failed, writes
    // nothing, and before it writes again takes the record again as a takeover does (RetakeOwnerAsync). One interval
    // leaves a whole interval of room under the two that a takeover waits.
    private bool KeepOwner(bool force = false)
    {
        var time = _options.TimeProvider;
        if (!force && TimeToHeartbeat() > TimeSpan.Zero)
        {
            return true;
        }

        var startedAt = time.GetTimestamp();
        _lastHeartbeatAt = startedAt;
        if (_ownerRecord is not { } mine)
        {
            LoseOwner("no longer holds this gateway's record");
            return false;
        }

        var next = AuditOwnerRecord.Format(_bootId, _ownerCounter + 1);
        try
        {
            var found = ReadOwner();
            if (found is null)
            {
                LoseOwner("is gone");
                return false;
            }

            // A write that failed may still have reached the file.
            if (!found.AsSpan().SequenceEqual(mine)
                && !(_ownerRecordTried is { } tried && found.AsSpan().SequenceEqual(tried)))
            {
                LoseOwner($"no longer holds this gateway's record (it holds {Holder(found)})");
                return false;
            }

            _ownerRecordTried = next;
            _ownerCounter++;
            WriteOwner(next);
        }
        catch (FileNotFoundException)
        {
            LoseOwner("is gone");
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Fault($"cannot read or write the owner record {_ownerPath}: {Describe(ex)}", ex);
            return false;
        }

        _ownerRecord = next;
        _ownerRecordTried = null;
        var took = time.GetElapsedTime(startedAt);
        if (took >= _options.OwnerHeartbeatInterval)
        {
            _ownerUnsure = true;
            var seconds = took.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture);
            Fault($"the owner record {_ownerPath} took {seconds} s to read back and write, long enough for "
                + "another gateway's takeover to have been written over; nothing is written until this gateway "
                + "has taken the record again (AUD-13)");
            return false;
        }

        return true;
    }

    // Section 7.5, the recovery after a heartbeat that may have written over a takeover (KeepOwner): the writer takes
    // its record again as a takeover does. It writes its record (a heartbeat, which reads the record back first, so
    // that another boot ID there still stops it at once), waits two intervals with nothing written, and reads it back
    // (the next heartbeat, at once). Only if it is still its own does the writer go on; another gateway's record then
    // means that gateway holds the folder, and this one stops writing and acts as a starting gateway (LoseOwner). A
    // heartbeat that fails or is slow again leaves it faulted, to try again at the next retry. A stop ends the wait.
    // True when it may write.
    private async Task<bool> RetakeOwnerAsync()
    {
        if (!KeepOwner(force: true))
        {
            return false;
        }

        var wait = _options.OwnerHeartbeatInterval * 2;
        if (_logger.IsEnabled(LogLevel.Warning))
        {
            LogOwnerRetake(_logger, _ownerPath, wait.TotalSeconds);
        }

        await Task.Delay(wait, _options.TimeProvider, _stopping.Token);
        if (!KeepOwner(force: true))
        {
            return false;
        }

        _ownerUnsure = false;
        LogOwnerTaken(_logger, _ownerPath);
        return true;
    }

    // Section 7.5: the audit folder itself is gone, or was replaced, so the lock this writer holds is on a file that is
    // gone from the path with it, and nothing in the folder can be tried again. Not ready until the writer has taken
    // the lock and the record again (TakeFolderAsync); the start rules then apply to what is there, so a folder created
    // empty gets a new chain. Logged once a streak, at the first: a folder that goes is an operator's act or a share
    // that lost it, not an error that a reconnect gives for a moment, as the lock's and the record's are, so the first
    // time says what happened, and audit_chain_lost and audit_owner_rejoined follow once the chain is open again.
    private void FolderGone()
    {
        _folderGone = false;
        SetState(new AuditWriterState(
            AuditWriterStatus.WaitingForLock,
            $"the audit folder {_folder} is gone or was replaced: taking the lock and the owner record again, which "
                + "creates the folder if it is not there (AUD-13)"));
        if (!_folderGoneLogged)
        {
            _folderGoneLogged = true;
            LogFolderGone(_logger, _folder);
        }
    }

    // Section 7.5: stops writing at once, and reports not ready. The record is not this writer's any more, so it is
    // never removed. The state shows it before the fence count goes up (see _fences), so that an entry an append queued
    // while it still saw the writer ready is never written later. What is in hand and queued is answered as not ready,
    // and RejoinAsync then acts as a starting gateway. Lines already written stay: the next start reads the chain from
    // the last line on disk, whoever wrote it.
    private void LoseOwner(string what)
    {
        _ownerRecord = null;
        _ownerRecordTried = null;
        _phase = Phase.Fenced;
        var reason = "the owner record " + _ownerPath + " " + what
            + ": another gateway may have taken over the audit folder, so this one (boot ID "
            + _bootId.ToString("D", CultureInfo.InvariantCulture)
            + ") has stopped writing; not ready until it has taken the record again as a starting gateway does, and "
            + "then it reads the chain again from the last line on disk (AUD-13)";
        SetState(new AuditWriterState(AuditWriterStatus.WaitingForOwner, reason));
        Interlocked.Increment(ref _fences);
        LogOwnerLost(_logger, reason);
    }

    // Section 7.5: after LoseOwner, the writer acts as a starting gateway. It closes the log file (forcing to disk the
    // lines it wrote before), answers every queued entry as not ready and forgets the chain, as the other writer may
    // have appended to it. It waits for the record as a start does, for as long as that takes, and once it holds the
    // record again, heartbeat first, it reruns the startup checks from the last line on disk (OpenChainAsync, as a
    // start: the partial-line recovery, the Restart, Missing pieces and start rules, and gateway_start), never from
    // what it last wrote. Once the last entry has been asked for (AppendLastAsync) the gateway is stopping: the writer
    // does not take the record, or does not open the chain if it took it meanwhile (OpenChainAsync looks again before
    // it writes), and waits for the stop, which removes a record of its own. A stop ends the wait.
    //
    // As a starting gateway takes the lock before the record, the writer lets go of the lock and takes it again before
    // it waits for the record, every time. The lock may be held on a file that is no longer at the lock's path: the
    // folder renamed and created again (mv audit audit.old && mkdir audit), which a heartbeat finds as a record that
    // is gone, or a folder removed and created again before the retry. Kept, it would leave the lock's path free for
    // another process on this host while this one writes a new chain there. On a single gateway with no rival it is
    // taken again at once. When a step found the audit folder itself gone or replaced (_folderGone), this is logged
    // first (FolderGone); a folder that turns out to be gone while the writer waits for the record does the same
    // (TakeFolderAsync).
    private async Task RejoinAsync()
    {
        var folderGone = _folderGone;
        await CloseLogAsync();
        AnswerQueued();
        ForgetChain();
        _ownerUnsure = false;
        _folderGone = false;

        // A rejoin writes gateway_start whatever the last line on disk is.
        _retaken = false;
        if (!Volatile.Read(ref _closing))
        {
            // The record is not this writer's any more (LoseOwner), or is gone with the folder: there is nothing to
            // remove, and one in a folder put in its place is watched as a start watches any record.
            _ownerRecord = null;
            _ownerRecordTried = null;
            await ReleaseLockAsync();
            if (folderGone)
            {
                FolderGone();
            }

            if (!await TakeFolderAsync(rejoining: true, lockHeld: false))
            {
                _phase = Phase.Done;
                return;
            }
        }

        if (Volatile.Read(ref _closing))
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, _stopping.Token);
        }

        _rejoining = true;
        if (KeepOwner(force: true))
        {
            await OpenChainAsync();
        }
    }

    // What the writer knew of the chain: the next start reads it again from the folder (OpenChainAsync). What is still
    // owed (partial lines moved, fsync failures, denies dropped) stays owed; the partial lines and the fsync failures
    // go with a chain whose log files turn out to be gone (CommitChain). The generation and instance_id of the chain
    // stay, and so do the last line it wrote and the last one it synced, so that the next opening can tell whether
    // what it finds is still that chain (ReadChainChange).
    private void ForgetChain()
    {
        _own.Clear();
        _instanceId = string.Empty;
        _logNumber = 0;
        _logSize = 0;
        _logHasEntries = false;
        _rotatedFrom = null;
        _nextSeq = 0;
        _prevHash = EntryHash.ZeroHash;
        _bufferSeq = 0;
        _bufferPrevHash = EntryHash.ZeroHash;
        _bufferLastTimestamp = string.Empty;
        _lastWritten = null;
        _unsynced = false;
    }

    // A clean stop, and any other stop of a writer that holds the folder, removes the record while it still holds what
    // this writer last wrote, so that the next start goes on at once rather than after the stale time (section 7.5: a
    // restart after a crash can wait). Best effort: a record left behind only makes the next start wait.
    private void ReleaseOwnerRecord()
    {
        if (_ownerRecord is not { } mine)
        {
            return;
        }

        var tried = _ownerRecordTried;
        _ownerRecord = null;
        _ownerRecordTried = null;
        try
        {
            var found = ReadOwner();
            if (found is not null
                && (found.AsSpan().SequenceEqual(mine) || (tried is not null && found.AsSpan().SequenceEqual(tried))))
            {
                BeforeOwnerRecord(AuditOwnerOperation.Remove);
                File.Delete(_ownerPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (_logger.IsEnabled(LogLevel.Warning))
            {
                LogOwnerReleaseFailed(_logger, _ownerPath, Describe(ex), _options.OwnerStaleAfter.TotalSeconds);
            }
        }
    }

    // A start until gateway_start has been written, and a recovery after a fault (proposal 6) after that: checks that the
    // folder is writable, recovers it (AUD-12), opens the log file, and writes the writer's own entries, in this order:
    // chain_start in a new chain; file_rotated where the log file is an empty highest file (added before the first
    // entry of the batch); chain_recovered with reason fsync_failed after a failed fsync not yet recorded (section 7.6);
    // chain_recovered with reason partial_line for each partly written line moved and not yet recorded, in file order;
    // gateway_start on a start and in a new chain. A start is also the first opening after the writer took the owner
    // record again, having stopped writing because another gateway took the folder over (section 7.5, RejoinAsync).
    // After the writer took its record again following a slow heartbeat (RetakeOwnerAsync), gateway_start is written
    // only when the last line on disk is not the last one this writer wrote: another gateway wrote meanwhile, and the
    // chain shows where this one went on. Every opening reads the chain from the folder and applies the start rules
    // (section 7.5): an empty folder starts a new chain and an unfinished first start is finished, also after this
    // writer has written entries, when its log files are gone (deleted logs are detected by anchors, VER-3). A problem
    // in the folder fails the writer for good; any other error leaves it faulted, to try again. A reopening that finds
    // a chain other than the one it had open (another instance_id, or a chain that ends before the last entry it had
    // forced to disk) stays not ready and changes nothing in the folder (ReadChainChange, RefuseChain).
    //
    // What the opening finds about the writer's chain (ReadChainChange) is applied only once the log file is open and
    // a new chain's file is known to be empty (CommitChain). An opening that faults before then (an instance_id or a
    // log file that cannot be created, an open that fails, or a file that holds entries after all) leaves what the
    // writer knows as it was: no audit_chain_lost, no new generation, and nothing owed is dropped, so that the retry
    // decides again from what is on disk then.
    private async Task OpenChainAsync()
    {
        var rejoining = _rejoining;
        var writeStart = !_startWritten || rejoining;
        _own.Clear();
        if (!CheckWritable())
        {
            return;
        }

        List<(MovedPartial Moved, PendingEntry Entry)> recovered = [];
        PendingEntry? fsyncRecovered = null;
        PendingEntry? gatewayStart = null;
        var fsyncFailuresCovered = _fsyncFailures;
        try
        {
            var found = AuditFolder.Inspect(_folder);
            if (found.Problem is { } problem)
            {
                RecordFailure(AuditOperation.Recover);
                Fail(problem);
                return;
            }

            var newChain = found.IsEmpty || found.IsUnfinishedFirstStart;

            // The last point at which a stop writes nothing.
            if (IsStopping)
            {
                await ReleaseFolderAsync();
                _phase = Phase.Done;
                return;
            }

            var change = ReadChainChange(found);
            if (change.Refusal is { } refusal)
            {
                RefuseChain(refusal);
                return;
            }

            if (change.NewGeneration)
            {
                // AUD-5: every chain has its gateway_start.
                writeStart = true;
            }
            else if (_retaken && !writeStart && !IsOwnLastLine(found))
            {
                writeStart = true;
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    var lastSeq = found.NextSeq - 1;
                    var ownSeq = _ownLast?.Seq ?? -1;
                    LogWrittenWhileUnsure(_logger, _folder, lastSeq, ownSeq);
                }
            }

            var createLog = false;
            if (found.IsEmpty)
            {
                var firstLog = Path.Combine(_folder, AuditFolder.LogFileName(AuditFolder.FirstLogNumber));
                StartChain(AuditFolder.CreateInstanceId(_folder, SyncFolder), firstLog);
                createLog = true;
            }
            else if (found.IsUnfinishedFirstStart)
            {
                // Not when the chain whose log files are gone had this instance_id: no first start was interrupted,
                // and audit_chain_lost says what happened.
                if (!change.KeepsLostInstanceId)
                {
                    var instancePath = Path.Combine(_folder, AuditFolder.InstanceIdFileName);
                    LogUnfinishedFirstStart(_logger, instancePath);
                }

                StartChain(found.InstanceId!, found.LogPath!);
                createLog = !AuditFolder.FileExists(found.LogPath!);
            }
            else
            {
                _instanceId = found.InstanceId!;
                _logPath = found.LogPath!;
                _nextSeq = found.NextSeq;
                _prevHash = found.PrevHash!;
            }

            // Section 7.6: the file before an empty highest file is recovered first, so after file_rotated the entries
            // record the moves in file order.
            if (found.PreviousPartialBytes > 0
                && !MovePartial(
                    found.PreviousLogPath!,
                    found.PreviousCompleteLength,
                    found.PreviousPartialBytes,
                    change.Generation))
            {
                return;
            }

            if (found.PartialBytes > 0
                && !MovePartial(_logPath, found.CompleteLength, found.PartialBytes, change.Generation))
            {
                return;
            }

            // Section 7.6: one chain_recovered for the fsyncs that failed since the last one was written; none in a new
            // chain for the fsyncs of the chain that is gone (section 7.5, CommitChain).
            if (fsyncFailuresCovered > _fsyncFailuresRecorded && !change.NewGeneration)
            {
                fsyncRecovered = new PendingEntry(FsyncFailedEntry(change));
                _own.Enqueue(fsyncRecovered);
            }

            // A chain_recovered for every move not yet recorded, in the order the moves were made, so one that an earlier
            // recovery made but could not write comes first; one that names a file of a chain that is gone goes with
            // it.
            foreach (var moved in _recovered)
            {
                if (change.Drops(moved))
                {
                    continue;
                }

                var entry = new PendingEntry(ChainRecoveredEntry(moved));
                recovered.Add((moved, entry));
                _own.Enqueue(entry);
            }

            _rotatedFrom = found.PreviousLogPath is { } previous ? Path.GetFileName(previous) : null;
            if (_rotatedFrom is not null)
            {
                LogContinuedFromPrevious(_logger, _logPath, _rotatedFrom);
            }

            if (writeStart)
            {
                gatewayStart = new PendingEntry(GatewayStartEntry());
                _own.Enqueue(gatewayStart);
            }

            // Section 7.5: a first log file that is not there yet is created, and the folder forced to disk, before it is
            // opened, as a rotation creates the next one; after the heartbeat, if it is due (KeepOwner).
            if (createLog)
            {
                if (!KeepOwner())
                {
                    return;
                }

                AuditFolder.CreateLogFile(_logPath, SyncFolder);
            }

            // The open file's own length, not the one the folder inspection read, which an SMB client may answer
            // from a size it has cached: a new chain's chain_start goes only into a file that holds nothing.
            _log = OpenLog(_logPath);
            _ = AuditFolder.TryParseLogFileName(Path.GetFileName(_logPath), out _logNumber);
            _logSize = _log.Length;
            _logHasEntries = _logSize > 0;
            if (newChain && _logSize > 0)
            {
                var bytes = _logSize.ToString(CultureInfo.InvariantCulture);
                RecordFailure(AuditOperation.Recover);
                Fault($"{_logPath} holds {bytes} bytes now, though the folder held no entry when it was read: not "
                    + "starting a new chain there; the folder is read again at the retry (section 7.5)");
                return;
            }

            CommitChain(change, fsyncFailuresCovered);
        }
        catch (Exception ex)
        {
            RecordFailure(AuditOperation.Recover);
            Fault($"cannot open the audit chain in {_folder}: {Describe(ex)}", ex);
            return;
        }

        // OPS-3: the last entry was asked for after RejoinAsync last looked, while the writer took the record again. A
        // writer that stopped writing writes nothing more then, gateway_start included, and waits for the stop, which
        // removes its record.
        if (rejoining && Volatile.Read(ref _closing))
        {
            await CloseLogAsync();
            await Task.Delay(Timeout.InfiniteTimeSpan, _stopping.Token);
        }

        _phase = Phase.Ready;
        await WriteBatchAsync(_own);
        if (gatewayStart is not null && IsWritten(gatewayStart))
        {
            Interlocked.Exchange(ref _gatewayStartSeq, gatewayStart.Completion.Task.Result.Seq);
        }

        foreach (var (moved, entry) in recovered)
        {
            if (IsWritten(entry))
            {
                _recovered.Remove(moved);
            }
        }

        // Only the failures counted before the entry was made: one during this batch, as at a rotation, is still owed.
        if (fsyncRecovered is not null && IsWritten(fsyncRecovered))
        {
            _fsyncFailuresRecorded = fsyncFailuresCovered;
        }

        if (_phase != Phase.Ready)
        {
            return;
        }

        _startWritten = true;
        _rejoining = false;
        _retaken = false;
        _folderGoneLogged = false;

        // At once, rather than within a second: a start or recovery is rare, and it leaves every line in the file on disk.
        if (_unsynced && !SyncLog())
        {
            return;
        }

        SetState(AuditWriterState.Ready);
        if (_faultLogged)
        {
            _faultLogged = false;
            LogReadyAgain(_logger);
        }

        if (rejoining)
        {
            var startSeq = Interlocked.Read(ref _gatewayStartSeq);
            LogOwnerRejoined(_logger, _ownerPath, _logPath, startSeq);
        }

        _started.TrySetResult(_state);
    }

    // Section 7.5, taking the folder again: what an opening finds about the chain this writer had open, before anything
    // of it is applied (CommitChain). A reopening applies the start rules as a fresh start does, so the chain on disk
    // is a new one from this writer's view (a new generation, NewGeneration) only where those rules start or finish
    // one: an empty folder, or an unfinished first start (the log files gone or empty). The chain this writer had open
    // is then lost if it held an entry (one this writer wrote, or one it found there), and the change names its
    // instance_id and the last seq this writer had forced to disk in it, if any (LostInstanceId, LostSyncedSeq; logged
    // as audit_chain_lost). A chain on disk that is not the one it had open keeps the writer not ready instead
    // (Refusal), as the Restart rule keeps a start not ready when the last line does not have the instance_id it
    // expects: a chain with another instance_id than the one this writer had open (another gateway started one in a
    // folder it found empty, or another folder was put in the place of this one), and, the one addition the rule makes,
    // a chain that ends before the last entry this writer had forced to disk (cut back, or put back from an older
    // copy). Either is read again at each retry, with the files left as they are, until an operator moves the folder's
    // contents aside, which leaves it empty.
    private ChainChange ReadChainChange(AuditFolderInspection found)
    {
        var newChain = found.IsEmpty || found.IsUnfinishedFirstStart;
        if (newChain)
        {
            var lost = _chainGeneration >= 0 && (_ownLast is not null || _lastSeqAtStart is not null);
            long? syncedSeq = _lastSynced is { } point && point.IsInChain(_chainInstanceId!, _chainGeneration)
                ? point.Seq
                : null;
            return new ChainChange(
                _chainGeneration + 1,
                NewGeneration: true,
                LastSeqAtStart: null,
                LostInstanceId: lost ? _chainInstanceId : null,
                LostSyncedSeq: lost ? syncedSeq : null,
                KeepsLostInstanceId: lost
                    && found.IsUnfinishedFirstStart
                    && string.Equals(found.InstanceId, _chainInstanceId, StringComparison.Ordinal),
                Refusal: null);
        }

        var refusal = _chainGeneration < 0 ? null : ChainRefusal(found);
        return new ChainChange(
            Math.Max(_chainGeneration, 0),
            NewGeneration: false,
            _folderRead ? _lastSeqAtStart : found.NextSeq - 1,
            LostInstanceId: null,
            LostSyncedSeq: null,
            KeepsLostInstanceId: false,
            refusal);
    }

    // Section 7.5: why the chain on disk, which the start rules would continue, is not the chain this writer had open,
    // or null when it is.
    private string? ChainRefusal(AuditFolderInspection found)
    {
        const string after = ". The folder is left as it is; to start a new chain there on purpose, move the "
            + "folder's contents aside (section 7.5)";
        var lastSeq = found.NextSeq - 1;

        // The file the last entry was read from: the one before an empty highest file, after a rotation cut short
        // (section 7.6, ContinueInto).
        var lastPath = found.PreviousLogPath ?? found.LogPath;
        if (!string.Equals(found.InstanceId, _chainInstanceId, StringComparison.Ordinal))
        {
            return "the last entry of " + lastPath + " has instance_id " + found.InstanceId + ", not "
                + _chainInstanceId + ", the chain this gateway had open: another gateway started a chain there, or "
                + "another folder was put in the place of this one" + after;
        }

        if (_lastSynced is { } synced
            && synced.IsInChain(found.InstanceId!, _chainGeneration)
            && lastSeq < synced.Seq)
        {
            var lastText = lastSeq.ToString(CultureInfo.InvariantCulture);
            var syncedText = synced.Seq.ToString(CultureInfo.InvariantCulture);
            return "the chain in " + lastPath + " (instance_id " + found.InstanceId + ") ends at seq " + lastText
                + ", before seq " + syncedText + ", the last entry this gateway had forced to disk: the log files "
                + "were cut back, or put back from an older copy" + after;
        }

        return null;
    }

    // Section 7.5: applies what the opening found (ReadChainChange), once the log file is open and checked. A new
    // chain is a new generation. The chain this writer had open, if it is lost, is logged first: deleted logs are
    // detected by anchors (VER-3), so the writer says which chain is gone, the last entry of it that it had forced to
    // disk, and how a check finds the loss, and goes on. The new chain carries nothing of the chain that is gone: it
    // has not had its gateway_start yet (AUD-5), and the startup anchor waits for that one (ANC-1), not for the old
    // chain's; a chain_recovered for a moved partial line names a file of the chain before, so it goes with it; and an
    // fsync failure owed to the chain that is gone is not recorded in the new one (no fsync failed in the new chain,
    // and its last_synced_seq would name a seq of the chain that is gone, which the error line covers). Denies dropped
    // are this run's, and are still recorded. The fence count goes up (see _fences), so that an entry queued by an
    // append that saw the writer ready in the chain before is never written in the new one (TryTake); the state is not
    // ready while the chain is opened.
    private void CommitChain(ChainChange change, long fsyncFailuresCovered)
    {
        _folderRead = true;
        _lastSeqAtStart = change.LastSeqAtStart;
        if (change.NewGeneration)
        {
            if (change.LostInstanceId is { } lostInstanceId)
            {
                LogLostChain(lostInstanceId, change.LostSyncedSeq, change.KeepsLostInstanceId);
            }

            _ownLast = null;
            _startWritten = false;
            Interlocked.Exchange(ref _gatewayStartSeq, -1);
            _recovered.RemoveAll(moved => change.Drops(moved));
            _fsyncFailuresRecorded = fsyncFailuresCovered;
            if (_chainGeneration >= 0)
            {
                Interlocked.Increment(ref _fences);
            }
        }

        _chainGeneration = change.Generation;
        _chainInstanceId = _instanceId;
    }

    // AUD-12: the partly written line goes to a .partial file of its own, and chain_recovered is to record its name and
    // length, never its bytes (AUD-11). The heartbeat comes first if it is due (section 7.5), as a recovery can take
    // several creates and forced writes. The move is made in the chain of that generation, the one the opening opens.
    // False when the writer must not write.
    private bool MovePartial(string logPath, long completeLength, long partialBytes, long generation)
    {
        if (!KeepOwner())
        {
            return false;
        }

        var partialFile = AuditFolder.MovePartial(logPath, completeLength, partialBytes, SyncFolder);
        LogPartialLineMoved(_logger, logPath, partialBytes, partialFile);
        _recovered.Add(new MovedPartial(partialFile, partialBytes, generation));
        return true;
    }

    private static JsonObject ChainRecoveredEntry(MovedPartial moved) => new()
    {
        [AuditFields.Type] = AuditFields.ChainRecovered,
        [AuditFields.Reason] = AuditFields.PartialLineReason,
        [AuditFields.PartialFile] = moved.PartialFile,
        [AuditFields.PartialBytes] = moved.PartialBytes,
    };

    // Section 7.6: after a failed fsync the entries written since the last good one may be gone from the disk, so the
    // recovery records the last entry known to be there. That is the last one this writer synced in the chain the
    // opening opens; when it has synced none there (its start sync failed), the last complete entry the chain held when
    // the writer first read it, which a restart had read back from the file. Only a failure in that chain is recorded:
    // one owed to a chain whose log files are gone goes with it (section 7.5, CommitChain).
    private JsonObject FsyncFailedEntry(ChainChange change)
    {
        var entry = new JsonObject
        {
            [AuditFields.Type] = AuditFields.ChainRecovered,
            [AuditFields.Reason] = AuditFields.FsyncFailedReason,
        };

        // Written only by an opening that continues the chain (an opening that starts a new chain writes none). In a
        // chain this writer started itself (in an empty folder, or finishing an unfinished first start) whose first
        // sync failed, no entry is known to be on disk, not even chain_start, so last_synced_seq is left out: a field
        // with no value is never written as null (section 7.3), and -1 is not a seq. Only a sync in this chain and
        // generation counts: an entry synced in a chain that is gone is not of this one, also when this chain kept its
        // instance_id.
        var synced = _lastSynced is { } point && point.IsInChain(_instanceId, change.Generation)
            ? point.Seq
            : (long?)null;
        if ((synced ?? change.LastSeqAtStart) is { } lastSyncedSeq)
        {
            entry[AuditFields.LastSyncedSeq] = lastSyncedSeq;
        }

        return entry;
    }

    private static bool IsWritten(PendingEntry entry) =>
        entry.Completion.Task is { IsCompletedSuccessfully: true, Result.IsWritten: true };

    // A first start (section 7.5), in an empty folder or finishing one that was interrupted: chain_start is the first
    // entry, in the first log file. instance_id is written before the log file is opened, so a crash in between leaves
    // a first start that the next start finishes. Each new chain is a new generation (CommitChain), also one that keeps
    // the instance_id of a chain whose log files are gone.
    private void StartChain(string instanceId, string logPath)
    {
        _instanceId = instanceId;
        _logPath = logPath;
        _nextSeq = 0;
        _prevHash = EntryHash.ZeroHash;
        _own.Enqueue(new PendingEntry(new JsonObject { [AuditFields.Type] = AuditFields.ChainStart }));
    }

    // Section 7.5: whether the last complete entry on disk is the last line this writer wrote.
    private bool IsOwnLastLine(AuditFolderInspection found) =>
        _ownLast is { } own
        && string.Equals(found.InstanceId, own.InstanceId, StringComparison.Ordinal)
        && found.NextSeq == own.Seq + 1
        && string.Equals(found.PrevHash, own.Hash, StringComparison.Ordinal);

    // Section 7.5: the log files of the chain this writer had open are gone (moved aside or deleted while it ran or had
    // stopped writing) or hold none of it any more (a share that dropped data after a failed fsync left an empty
    // audit-000001.jsonl): an error line that names the chain and the last entry of it this writer had forced to disk,
    // the most that anchors can have named, and which gravenward verify run finds the loss. It is an operating log
    // line only (TEL-3), never an entry of the new chain, which starts with chain_start at seq 0 (AUD-1).
    private void LogLostChain(string instanceId, long? syncedSeq, bool keepsInstanceId)
    {
        if (!_logger.IsEnabled(LogLevel.Error))
        {
            return;
        }

        var synced = syncedSeq is { } seq
            ? "the last entry of it this gateway had forced to disk is seq "
                + seq.ToString(CultureInfo.InvariantCulture)
            : "this gateway had forced no entry of it to disk";
        var detection = keepsInstanceId
            ? "the new chain keeps that instance_id, so gravenward verify --anchors on this folder reports an "
                + "anchor of the chain that is gone as hash_differs or missing_from_chain"
            : "the new chain has a new instance_id, so gravenward verify --anchors on this folder lists the "
                + "anchors of the chain that is gone as other_instance_not_checked and passes; verify a parent "
                + "folder that holds this one with --all-instances, which reports that instance_id as "
                + "log_missing";
        LogChainLost(_logger, _folder, instanceId, synced, detection);
    }

    // Section 7.5: the reopening found a chain other than the one this writer had open (ReadChainChange). Not ready, as
    // a start that the Restart rule refuses, but tried again at each retry, as the folder can be put right while the
    // gateway runs: once its contents are moved aside, the retry finds it empty and starts a new chain. Nothing in the
    // folder is changed meanwhile. Logged at the first refusal and whenever the reason changes; audit_ready_again
    // follows once the chain is open.
    private void RefuseChain(string reason)
    {
        RecordFailure(AuditOperation.Recover);
        bool changed;
        lock (_gate)
        {
            changed = _state.Status != AuditWriterStatus.Faulted
                || !string.Equals(_state.Reason, reason, StringComparison.Ordinal);
            if (_state.Status is not (AuditWriterStatus.Stopped or AuditWriterStatus.Failed))
            {
                _state = new AuditWriterState(AuditWriterStatus.Faulted, reason);
            }
        }

        _phase = Phase.Faulted;
        _faultLogged = true;
        if (changed)
        {
            LogChainRefused(_logger, reason, _options.RetryInterval.TotalSeconds);
        }

        _started.TrySetResult(_state);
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

    // Ready: writes queued entries as they come, forces them to disk within a second (AUD-10) and checks the folder
    // (OPS-2), until a fault, or until DisposeAsync has closed the queue and it is empty. Before each batch, and before
    // each wait, it records denies dropped since the last such entry (section 7.7). The owner record's heartbeat comes
    // before anything is written once its interval has passed (section 7.5), also after a wait that outlasted it, as
    // when the process was paused.
    private async Task WriteQueuedAsync()
    {
        var reader = _queue.Reader;
        while (_phase == Phase.Ready)
        {
            if (!KeepOwner())
            {
                break;
            }

            await RecordDroppedAsync();
            if (_phase != Phase.Ready)
            {
                break;
            }

            if (!reader.TryPeek(out _))
            {
                var waited = await WaitForEntriesAsync(TimeToNextCheck());
                if (waited == WaitResult.Closed)
                {
                    // OPS-3: the last entries are on disk before the file is closed.
                    if (!_unsynced || SyncLog())
                    {
                        _phase = Phase.Done;
                    }

                    continue;
                }

                if (waited == WaitResult.TimedOut)
                {
                    RunChecks();
                    continue;
                }
            }

            if (!KeepOwner())
            {
                break;
            }

            await WriteBatchAsync(own: null);
            if (_phase == Phase.Ready)
            {
                RunChecks();
            }
        }
    }

    // Faulted (proposal 6): closes the log file, after forcing to disk the lines written before the fault, and answers
    // every entry that arrives as failed, then after the retry interval recovers the folder as a start does, from the
    // last line on disk, after a heartbeat (section 7.5), or, after a heartbeat that may have written over a takeover,
    // after taking the record again (RetakeOwnerAsync), and then with gateway_start first if another gateway wrote
    // meanwhile (OpenChainAsync). When a fault found the audit folder itself gone or replaced, it takes the lock and
    // the record again instead, which creates the folder if it is not there (RejoinAsync). The heartbeat goes on
    // meanwhile, as the writer still holds the folder; one that finds another gateway's record ends it (LoseOwner). A
    // stop ends it too.
    private async Task RetryAsync()
    {
        await CloseLogAsync();
        var faultedAt = _options.TimeProvider.GetTimestamp();
        while (true)
        {
            AnswerQueued();
            var remaining = _options.RetryInterval - _options.TimeProvider.GetElapsedTime(faultedAt);
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            var heartbeat = TimeToHeartbeat();
            if (heartbeat <= TimeSpan.Zero)
            {
                // A heartbeat that fails leaves the writer faulted; one that finds another gateway's record fences it.
                _ = KeepOwner();
                if (_phase is Phase.Done or Phase.Fenced)
                {
                    return;
                }

                continue;
            }

            if (await WaitForEntriesAsync(heartbeat < remaining ? heartbeat : remaining) == WaitResult.Closed)
            {
                _phase = Phase.Done;
                return;
            }
        }

        if (IsStopping)
        {
            _phase = Phase.Done;
            return;
        }

        // Section 7.5: a fault that found the audit folder itself gone, or replaced, would only come back at every
        // retry, so the writer takes the folder again as a starting gateway does (RejoinAsync).
        if (_folderGone)
        {
            await RejoinAsync();
            return;
        }

        if (_ownerUnsure)
        {
            if (await RetakeOwnerAsync())
            {
                // Another gateway may have written meanwhile: the chain is read from disk only, as a start reads it.
                ForgetChain();
                _retaken = true;
                await OpenChainAsync();
            }
        }
        else if (KeepOwner(force: true))
        {
            await OpenChainAsync();
        }
    }

    private async Task<WaitResult> WaitForEntriesAsync(TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero)
        {
            return WaitResult.TimedOut;
        }

        using var timer = new CancellationTokenSource(timeout, _options.TimeProvider);
        try
        {
            return await _queue.Reader.WaitToReadAsync(timer.Token) ? WaitResult.Entries : WaitResult.Closed;
        }
        catch (OperationCanceledException) when (timer.IsCancellationRequested)
        {
            return WaitResult.TimedOut;
        }
    }

    private TimeSpan TimeToNextCheck()
    {
        var time = _options.TimeProvider;
        var next = _options.WriteCheckInterval - time.GetElapsedTime(_lastWriteCheckAt);
        var heartbeat = TimeToHeartbeat();
        next = heartbeat < next ? heartbeat : next;
        if (_unsynced)
        {
            var sync = SyncInterval - time.GetElapsedTime(_lastSyncAt);
            next = sync < next ? sync : next;
        }

        return next;
    }

    // AUD-10: a write more than a second after the last sync is synced at once; otherwise the sync waits until a second
    // after the last one, so entries written meanwhile are synced together.
    private void RunChecks()
    {
        var time = _options.TimeProvider;
        if (_unsynced && time.GetElapsedTime(_lastSyncAt) >= SyncInterval && !SyncLog())
        {
            return;
        }

        if (time.GetElapsedTime(_lastWriteCheckAt) >= _options.WriteCheckInterval)
        {
            CheckWritable();
        }
    }

    // One batch: entries are taken from own, or from the queue up to the batch limits, and their lines written in one
    // write, or more when a rotation falls inside the batch. Every entry taken is answered, as written or not.
    private async Task WriteBatchAsync(Queue<PendingEntry>? own)
    {
        var maxEntries = own is null ? _options.MaxBatchEntries : int.MaxValue;
        _inHand.Clear();
        _buffered.Clear();
        _batch.ResetWrittenCount();
        _bufferSeq = _nextSeq;
        _bufferPrevHash = _prevHash;
        while (_inHand.Count < maxEntries
            && (own is not null || _batch.WrittenCount < MaxBatchBytes)
            && !EndsBeforeLast(own)
            && TryTake(own, out var pending))
        {
            _inHand.Add(pending);
            if (!await AddEntryAsync(pending))
            {
                AnswerInHand();
                return;
            }
        }

        if (!await FlushAsync())
        {
            AnswerInHand();
        }
    }

    private bool TryTake(Queue<PendingEntry>? own, [MaybeNullWhen(false)] out PendingEntry pending)
    {
        if (own is not null)
        {
            return own.TryDequeue(out pending);
        }

        while (_queue.Reader.TryRead(out pending))
        {
            _lastTaken |= pending.IsLast;
            if (pending.Fence == Interlocked.Read(ref _fences))
            {
                return true;
            }

            // Section 7.5: queued by an append that saw the writer ready before it stopped writing, as another gateway
            // had taken the folder over, or before it opened a new chain in place of the one it wrote. Never written
            // after the writer has taken the record again, or in the new chain.
            pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.NotReady));
        }

        return false;
    }

    // A batch from the queue ends before the last entry while drops are still to be recorded, so that RecordDroppedAsync
    // writes denies_dropped before it.
    private bool EndsBeforeLast(Queue<PendingEntry>? own) =>
        own is null
        && _inHand.Count > 0
        && _queue.Reader.TryPeek(out var next)
        && next.IsLast
        && Interlocked.Read(ref _deniesDropped) > _deniesDroppedRecorded;

    // Section 7.7: one denies_dropped entry for the denies dropped since the last one, once the queue is below the drop
    // threshold again, or holds only the last entry, which no drop can follow. Read under the lock, as each drop is
    // counted: a drop counted after this read was made while the queue still held entries, so a batch follows and this
    // runs again. One that is not written stays owed, as an fsync failure does.
    private async Task RecordDroppedAsync()
    {
        long dropped;
        lock (_gate)
        {
            dropped = Interlocked.Read(ref _deniesDropped);
            if (dropped == _deniesDroppedRecorded
                || _lastTaken
                || (_queue.Reader.Count >= _dropThreshold && !(_queue.Reader.TryPeek(out var next) && next.IsLast)))
            {
                return;
            }
        }

        var entry = new PendingEntry(new JsonObject
        {
            [AuditFields.Type] = AuditFields.DeniesDropped,
            [AuditFields.Count] = dropped - _deniesDroppedRecorded,
        });
        _own.Clear();
        _own.Enqueue(entry);
        await WriteBatchAsync(_own);
        if (IsWritten(entry))
        {
            _deniesDroppedRecorded = dropped;
        }
    }

    // Adds the entry's line to the batch, after the file_rotated entry where the log file still needs one. Where the line
    // would take a file that already holds an entry past the rotation size, the lines before it are written and the
    // next file started first (AUD-7), so an entry larger than the size still goes into a file of its own. False when
    // the writer can no longer write.
    private async Task<bool> AddEntryAsync(PendingEntry pending)
    {
        if (_rotatedFrom is not null)
        {
            AddFileRotated();
        }

        if (!TryFormat(pending, out var line, out var hash, out var timestamp))
        {
            return true;
        }

        if (_logHasEntries && _logSize + _batch.WrittenCount + line.Length + 1 > _rotateBytes)
        {
            if (!await FlushAsync() || !await RotateAsync())
            {
                return false;
            }

            AddFileRotated();

            // Again: seq and prev_hash have moved on by the file_rotated entry.
            if (!TryFormat(pending, out line, out hash, out timestamp))
            {
                return true;
            }
        }

        AddLine(line);
        _buffered.Add((pending, AuditAppendResult.Written(_bufferSeq, hash)));
        _bufferSeq++;
        _bufferPrevHash = hash;
        _bufferLastTimestamp = timestamp;
        _logHasEntries = true;
        return true;
    }

    // AUD-7: the first entry of a log file after a rotation, linked to the last entry of the file before.
    private void AddFileRotated()
    {
        var entry = new JsonObject
        {
            [AuditFields.Type] = AuditFields.FileRotated,
            [AuditFields.OldFile] = _rotatedFrom,
            [AuditFields.OldLastHash] = _bufferPrevHash,
        };
        var line = FormatLine(entry, _bufferSeq, _bufferPrevHash, out var hash, out var timestamp);
        AddLine(line);
        _bufferSeq++;
        _bufferPrevHash = hash;
        _bufferLastTimestamp = timestamp;
        _rotatedFrom = null;
    }

    // No canonical form, a hash member added after the entry was queued, or too long a line: the caller's fault, so only
    // this entry is refused.
    private bool TryFormat(PendingEntry pending, out byte[] line, out string hash, out string timestamp)
    {
        try
        {
            line = FormatLine(pending.Fields, _bufferSeq, _bufferPrevHash, out hash, out timestamp);
        }
        catch (Exception ex) when (ex is CanonicalJsonException or ArgumentException)
        {
            line = [];
            hash = string.Empty;
            timestamp = string.Empty;
            pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.InvalidEntry));
            return false;
        }

        if (line.Length > MaxLineBytes)
        {
            pending.Completion.TrySetResult(AuditAppendResult.NotWritten(AuditAppendStatus.InvalidEntry));
            return false;
        }

        return true;
    }

    private byte[] FormatLine(JsonObject entry, long seq, string prevHash, out string hash, out string timestamp)
    {
        timestamp = FormatTimestamp(_options.TimeProvider.GetUtcNow());
        entry[AuditFields.Version] = _formatVersion;
        entry[AuditFields.Seq] = seq;
        entry[AuditFields.Timestamp] = timestamp;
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

    // One write of whole lines, then a flush to the operating system; the callers whose lines they are hear of it now,
    // before the sync (AUD-10). After a failure the file may end in part of a line, which recovery moves aside (AUD-12).
    // The heartbeat comes first if it is due (section 7.5): a batch that spans a rotation, or the writer's own entries
    // after a recovery, write more than once, and no write lands long after the record was last read back.
    private async Task<bool> FlushAsync()
    {
        if (_batch.WrittenCount == 0)
        {
            return true;
        }

        if (!KeepOwner())
        {
            return false;
        }

        var startedAt = _options.TimeProvider.GetTimestamp();
        try
        {
            await _log!.WriteAsync(_batch.WrittenMemory);
            await _log.FlushAsync();
        }
        catch (Exception ex)
        {
            RecordFailure(AuditOperation.Write);

            // Every entry of the batch is answered Failed, yet a write cut short may have put some of their lines in the
            // file whole. Those lines stay: the writer never removes a complete line (AUD-2), and the retry continues the
            // chain after them, so an entry answered Failed can still be in the log. Only the part of a line after them
            // is moved aside (AUD-12).
            Fault($"cannot write to {_logPath}: {Describe(ex)}", ex);
            return false;
        }

        RecordDuration(AuditOperation.Write, startedAt);
        _logSize += _batch.WrittenCount;
        _batch.ResetWrittenCount();
        _nextSeq = _bufferSeq;
        _prevHash = _bufferPrevHash;
        _lastWritten = new AuditSyncPoint(_instanceId, _bufferSeq - 1, _bufferPrevHash, _bufferLastTimestamp)
        {
            Generation = _chainGeneration,
        };
        _ownLast = _lastWritten;
        _unsynced = true;

        // Before the callers hear of it, so that a caller who sees its entry written also sees readiness updated.
        Interlocked.Increment(ref _batchesWritten);
        QueueStillFull();
        foreach (var (entry, result) in _buffered)
        {
            entry.Completion.TrySetResult(result);
        }

        _buffered.Clear();
        return true;
    }

    // AUD-7 (proposal 3): the old file is forced to disk and closed before the next-numbered one is created, so the new
    // file never holds entries while the old one's last entries may not be on disk. The heartbeat comes first if it is
    // due (section 7.5).
    private async Task<bool> RotateAsync()
    {
        if (!KeepOwner())
        {
            return false;
        }

        var oldName = Path.GetFileName(_logPath);
        if (_logNumber >= AuditFolder.LastLogNumber)
        {
            RecordFailure(AuditOperation.Rotate);
            Fail($"{_logPath} has reached the rotation size and no log file can follow it (AUD-7)");
            return false;
        }

        var nextNumber = _logNumber + 1;
        var nextPath = Path.Combine(_folder, AuditFolder.LogFileName(nextNumber));
        // A sync that fails is counted as a sync failure; anything after it as a failed rotation.
        var synced = false;
        try
        {
            ForceToDisk();
            synced = true;
            await CloseLogAsync();
            AuditFolder.CreateLogFile(nextPath, SyncFolder);
            _log = OpenLog(nextPath);
        }
        catch (Exception ex)
        {
            if (synced)
            {
                RecordFailure(AuditOperation.Rotate);
            }

            Fault($"cannot start {nextPath} after {oldName} (AUD-7): {Describe(ex)}", ex);
            return false;
        }

        _logPath = nextPath;
        _logNumber = nextNumber;
        _logSize = 0;
        _logHasEntries = false;
        _rotatedFrom = oldName;
        LogRotated(_logger, nextPath, oldName);
        return true;
    }

    private bool SyncLog()
    {
        try
        {
            ForceToDisk();
            return true;
        }
        catch (Exception ex)
        {
            Fault($"cannot force {_logPath} to disk (AUD-10): {Describe(ex)}", ex);
            return false;
        }
    }

    // ANC-6. After a failed fsync the system may have dropped the written pages and marked them clean, so a later fsync
    // that succeeds says nothing about them. The lines written before any failure are therefore never recorded as synced:
    // LastSynced stays where it was, and moves on only for a line written after the failure and then synced. Every
    // failure is counted, so that the recovery after it records it (section 7.6).
    private void ForceToDisk()
    {
        var startedAt = _options.TimeProvider.GetTimestamp();
        try
        {
            switch (_log)
            {
                case FileStream file:
                    file.Flush(flushToDisk: true);
                    break;
                case IFlushToDisk custom:
                    custom.FlushToDisk();
                    break;
                default:
                    throw new InvalidOperationException("The audit log stream cannot be forced to disk.");
            }
        }
        catch
        {
            _lastWritten = null;
            _unsynced = false;
            _fsyncFailures++;
            RecordFailure(AuditOperation.Sync);
            throw;
        }

        RecordDuration(AuditOperation.Sync, startedAt);
        _lastSyncAt = _options.TimeProvider.GetTimestamp();
        _unsynced = false;
        if (_lastWritten is { } written)
        {
            _lastSynced = written;
        }
    }

    // Before the log file is closed, or left open by a writer that has failed: lines written and not yet forced to disk
    // are forced now, so that LastSynced can name them (AUD-10). A failure here leaves them unrecorded, as ForceToDisk
    // says; the file is closed or left all the same.
    private void SyncBeforeClose()
    {
        if (!_unsynced || _log is null)
        {
            return;
        }

        try
        {
            ForceToDisk();
        }
        catch (Exception ex)
        {
            if (_logger.IsEnabled(LogLevel.Error))
            {
                LogSyncBeforeCloseFailed(_logger, _logPath, Describe(ex));
            }
        }
    }

    // Best effort, after a file is created or cut in the folder: a folder that cannot be forced to disk is logged once,
    // and the writer goes on.
    private void SyncFolder(string folder)
    {
        var failure = _options.SyncFolder is { } sync ? sync(folder) : AuditFolder.SyncDirectory(folder);
        if (failure is not null && !_folderSyncFailureLogged)
        {
            _folderSyncFailureLogged = true;
            LogFolderSyncFailed(_logger, folder, failure);
        }
    }

    // OPS-2, and section 7.5: the folder is writable, and its lock file is still the one this writer holds the lock on
    // (LockFileReplaced). A folder replaced faults the writer, and the retry takes the folder again (RetryAsync).
    private bool CheckWritable()
    {
        try
        {
            if (_options.CheckWritable is { } check)
            {
                check(_folder);
            }
            else
            {
                AuditFolder.CheckWritable(_folder);
            }
        }
        catch (Exception ex)
        {
            RecordFailure(AuditOperation.WriteCheck);
            Fault($"the audit folder {_folder} is not writable: {Describe(ex)}", ex);
            return false;
        }

        if (LockFileReplaced() is { } replaced)
        {
            RecordFailure(AuditOperation.WriteCheck);
            _folderGone = true;
            Fault(replaced);
            return false;
        }

        _lastWriteCheckAt = _options.TimeProvider.GetTimestamp();
        return true;
    }

    // Section 7.5: why the lock file at its path is not the one this writer holds the lock on, or null when it is, or
    // when that cannot be told just now (the write check says whether the folder can be used). An audit folder renamed
    // or removed while the writer runs and then created again (mv audit audit.old && mkdir audit, or a copy put in its
    // place) leaves the lock held on a file that is no longer at the path, so that another process on this host could
    // take the lock there, and the open log file writing into the folder that went. Where the writer knows the lock
    // file's device and inode (HeldLockIdentity, on Linux) it compares them with the file at the path, which finds a
    // copy too; elsewhere it looks only for the file. Cheap: one statx, or one lookup, at each write check.
    private string? LockFileReplaced()
    {
        if (_lockFile is null)
        {
            return null;
        }

        bool missing;
        if (_lockIdentity is { } held)
        {
            var found = AuditLock.IdentityOf(_lockPath, out missing);
            if (!missing && (found is null || found == held))
            {
                return null;
            }
        }
        else
        {
            try
            {
                missing = !AuditFolder.FileExists(_lockPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }

            if (!missing)
            {
                return null;
            }
        }

        var what = missing ? "is gone" : "is not the file this gateway holds the lock on";
        return $"the lock file {_lockPath} {what}: the audit folder was replaced (renamed or removed, and created "
            + "again) while the gateway ran; taking the lock and the owner record again (AUD-13, section 7.5)";
    }

    // Failed, as a write may have put some of them in the file; not ready when the writer stopped writing before the
    // write, having found another gateway's owner record (section 7.5).
    private void AnswerInHand()
    {
        var failed = AuditAppendResult.NotWritten(
            _phase == Phase.Fenced ? AuditAppendStatus.NotReady : AuditAppendStatus.Failed);
        foreach (var pending in _inHand)
        {
            pending.Completion.TrySetResult(failed);
        }

        _inHand.Clear();
        _buffered.Clear();
        _batch.ResetWrittenCount();
    }

    private void AnswerQueued()
    {
        var notWritten = AuditAppendResult.NotWritten(NotWrittenStatus(_state));
        while (_queue.Reader.TryRead(out var pending))
        {
            pending.Completion.TrySetResult(notWritten);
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
    // appends the latest mark counts. The mark is loose: a batch that ended after the count was read but before the
    // refused TryWrite counts as written after the refusal. That is safe, because that batch was still a successful
    // write after the append began, and the flag also clears only once the queue is below half full, which is what
    // gives room again; at worst readiness returns one batch early, never while the queue is at or above half, and the
    // next refused append marks it again.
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
            LogQueueFull(_logger, _options.QueueCapacity);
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

        LogQueueBelowHalf(_logger);
        return false;
    }

    // Failed and Stopped are final; Faulted turns back into Ready once a recovery succeeds.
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

    // Proposal 6, for a step that threw: as below. Section 7.5: an error that says the audit folder itself is gone has
    // the next retry take the folder again (RetryAsync); a file missing from a folder that is there gives
    // FileNotFoundException instead.
    private void Fault(string reason, Exception exception)
    {
        _folderGone |= exception is DirectoryNotFoundException;
        Fault(reason);
    }

    // Proposal 6: a write, sync, rotation or write check failed. Appends fail until a retry recovers the folder.
    private void Fault(string reason)
    {
        bool changed;
        lock (_gate)
        {
            changed = _state.Status != AuditWriterStatus.Faulted || !string.Equals(_state.Reason, reason, StringComparison.Ordinal);
            if (_state.Status is not (AuditWriterStatus.Stopped or AuditWriterStatus.Failed))
            {
                _state = new AuditWriterState(AuditWriterStatus.Faulted, reason);
            }
        }

        _phase = Phase.Faulted;
        if (!_faultLogged)
        {
            _faultLogged = true;
            LogFaulted(_logger, reason, _options.RetryInterval.TotalSeconds);
        }
        else if (changed)
        {
            LogStillFaulted(_logger, reason);
        }

        _started.TrySetResult(_state);
    }

    // For good: the folder cannot be used as it is, or the writer cannot go on. Nothing is tried again. Lines already
    // written are forced to disk first; the log file stays open until DisposeAsync.
    private void Fail(string reason)
    {
        SyncBeforeClose();
        lock (_gate)
        {
            if (_state.Status is not (AuditWriterStatus.Stopped or AuditWriterStatus.Failed))
            {
                _state = new AuditWriterState(AuditWriterStatus.Failed, reason);
            }
        }

        _phase = Phase.Done;
        _queue.Writer.TryComplete();
        LogFailed(_logger, reason);
        _started.TrySetResult(_state);
    }

    private async Task CloseLogAsync()
    {
        if (_log is { } log)
        {
            SyncBeforeClose();
            _log = null;
            try
            {
                await log.DisposeAsync();
            }
            catch (Exception ex)
            {
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    LogCloseFailed(_logger, _logPath, Describe(ex));
                }
            }
        }
    }

    private async Task CloseFilesAsync()
    {
        await CloseLogAsync();
        await ReleaseFolderAsync();
    }

    // Reasons and operating log lines name files but never hold entry contents (AUD-11, AGENTS.md): a file system error
    // gives its message, which names the file and the cause; any other exception only its type.
    private static string Describe(Exception exception) =>
        exception is IOException or UnauthorizedAccessException ? exception.Message : exception.GetType().Name;

    private static string Unexpected(Exception exception) => $"the audit writer stopped on an unexpected {exception.GetType().Name}";

    // DisposeAsync sets Stopped before it cancels, so either one means a stop.
    private bool IsStopping => _stopping.IsCancellationRequested || _state.Status == AuditWriterStatus.Stopped;

    private void RecordDuration(AuditOperation operation, long startedAt)
    {
        if (_options.Metrics is not { } metrics)
        {
            return;
        }

        try
        {
            metrics.RecordDuration(operation, _options.TimeProvider.GetElapsedTime(startedAt));
        }
        catch (Exception)
        {
            // A metric never breaks the writer.
        }
    }

    private void RecordFailure(AuditOperation operation)
    {
        try
        {
            _options.Metrics?.RecordFailure(operation);
        }
        catch (Exception)
        {
            // A metric never breaks the writer.
        }
    }

    // TEL-3: the operating log. Lines name files but never hold entry contents (AUD-11).
    [LoggerMessage(EventId = 1, EventName = "audit_lock_held_elsewhere", Level = LogLevel.Warning,
        Message = "the audit lock on {LockPath} is held elsewhere; not ready until it is released (AUD-13)")]
    private static partial void LogLockHeldElsewhere(ILogger logger, string lockPath);

    [LoggerMessage(EventId = 2, EventName = "audit_lock_taken", Level = LogLevel.Information,
        Message = "took the lock on {LockPath}")]
    private static partial void LogLockTaken(ILogger logger, string lockPath);

    [LoggerMessage(EventId = 3, EventName = "audit_unfinished_first_start", Level = LogLevel.Warning,
        Message = "{InstancePath} exists but no audit entry was written yet: finishing a first start that was "
            + "interrupted, with the same instance_id (section 7.5)")]
    private static partial void LogUnfinishedFirstStart(ILogger logger, string instancePath);

    [LoggerMessage(EventId = 4, EventName = "audit_chain_continued", Level = LogLevel.Warning,
        Message = "{LogPath} holds no complete line: continuing the chain from the last entry of {PreviousFile} "
            + "(AUD-7, AUD-12)")]
    private static partial void LogContinuedFromPrevious(ILogger logger, string logPath, string previousFile);

    [LoggerMessage(EventId = 5, EventName = "audit_ready_again", Level = LogLevel.Information,
        Message = "ready again: the audit folder is writable and the chain is open (AUD-9)")]
    private static partial void LogReadyAgain(ILogger logger);

    [LoggerMessage(EventId = 6, EventName = "audit_partial_line_moved", Level = LogLevel.Warning,
        Message = "moved a partly written last line of {LogPath} ({PartialBytes} bytes) to {PartialFile} (AUD-12)")]
    private static partial void LogPartialLineMoved(
        ILogger logger, string logPath, long partialBytes, string partialFile);

    [LoggerMessage(EventId = 7, EventName = "audit_rotated", Level = LogLevel.Information,
        Message = "started {LogPath}: {PreviousFile} reached the rotation size (AUD-7)")]
    private static partial void LogRotated(ILogger logger, string logPath, string previousFile);

    [LoggerMessage(EventId = 8, EventName = "audit_sync_before_close_failed", Level = LogLevel.Error,
        Message = "cannot force {LogPath} to disk before closing it (AUD-10): {Problem}")]
    private static partial void LogSyncBeforeCloseFailed(ILogger logger, string logPath, string problem);

    [LoggerMessage(EventId = 9, EventName = "audit_folder_sync_failed", Level = LogLevel.Warning,
        Message = "cannot force the folder {Folder} to disk ({Problem}): a file created or cut there may not survive "
            + "a power loss; logged only once")]
    private static partial void LogFolderSyncFailed(ILogger logger, string folder, string problem);

    [LoggerMessage(EventId = 10, EventName = "audit_queue_full", Level = LogLevel.Warning,
        Message = "not ready: the audit queue is full ({Capacity} entries); appends are refused until there is room "
            + "(AUD-9)")]
    private static partial void LogQueueFull(ILogger logger, int capacity);

    [LoggerMessage(EventId = 11, EventName = "audit_queue_below_half", Level = LogLevel.Information,
        Message = "the audit queue is below half full again (AUD-9)")]
    private static partial void LogQueueBelowHalf(ILogger logger);

    [LoggerMessage(EventId = 12, EventName = "audit_faulted", Level = LogLevel.Error,
        Message = "not ready: {Reason}; trying again every {Seconds} s (AUD-9)")]
    private static partial void LogFaulted(ILogger logger, string reason, double seconds);

    [LoggerMessage(EventId = 13, EventName = "audit_still_faulted", Level = LogLevel.Error,
        Message = "still not ready: {Reason}")]
    private static partial void LogStillFaulted(ILogger logger, string reason);

    [LoggerMessage(EventId = 14, EventName = "audit_failed", Level = LogLevel.Error, Message = "not ready: {Reason}")]
    private static partial void LogFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 15, EventName = "audit_close_failed", Level = LogLevel.Warning,
        Message = "cannot close {LogPath}: {Problem}")]
    private static partial void LogCloseFailed(ILogger logger, string logPath, string problem);

    [LoggerMessage(EventId = 16, EventName = "audit_stop_wait_ended", Level = LogLevel.Warning,
        Message = "stopped waiting for the audit writer after {Seconds} s: a write to {LogPath} has not ended; the "
            + "files are closed if it does")]
    private static partial void LogStopWaitEnded(ILogger logger, double seconds, string logPath);

    [LoggerMessage(EventId = 17, EventName = "audit_owner_held_elsewhere", Level = LogLevel.Warning,
        Message = "the owner record {OwnerPath} holds another gateway's record ({Holder}; this gateway's boot ID is "
            + "{BootId}); not ready until it has not changed for {Seconds} s (AUD-13)")]
    private static partial void LogOwnerHeldElsewhere(
        ILogger logger, string ownerPath, string holder, Guid bootId, double seconds);

    [LoggerMessage(EventId = 18, EventName = "audit_owner_stale", Level = LogLevel.Warning,
        Message = "the owner record {OwnerPath} has not changed for {Seconds} s: taking the audit folder over, and "
            + "reading the record back in {WaitSeconds} s (AUD-13)")]
    private static partial void LogOwnerStale(ILogger logger, string ownerPath, double seconds, double waitSeconds);

    [LoggerMessage(EventId = 19, EventName = "audit_owner_takeover_lost", Level = LogLevel.Warning,
        Message = "another gateway wrote or removed the owner record {OwnerPath} during the takeover (it holds "
            + "{Holder}); still not ready, and watching the record again (AUD-13)")]
    private static partial void LogOwnerTakeoverLost(ILogger logger, string ownerPath, string holder);

    [LoggerMessage(EventId = 20, EventName = "audit_owner_taken", Level = LogLevel.Information,
        Message = "took the owner record {OwnerPath}")]
    private static partial void LogOwnerTaken(ILogger logger, string ownerPath);

    [LoggerMessage(EventId = 21, EventName = "audit_owner_release_failed", Level = LogLevel.Warning,
        Message = "cannot remove the owner record {OwnerPath} at the stop: {Problem}; the next start waits until it "
            + "has not changed for {Seconds} s")]
    private static partial void LogOwnerReleaseFailed(ILogger logger, string ownerPath, string problem, double seconds);

    [LoggerMessage(EventId = 22, EventName = "audit_owner_record_failed", Level = LogLevel.Warning,
        Message = "cannot read or write the owner record {OwnerPath} ({Count} failures in a row, the last: {Problem}); "
            + "still not ready, trying again every {Seconds} s, and watching the record from the start once it can be "
            + "read; logged once until then (AUD-13)")]
    private static partial void LogOwnerRecordFailed(
        ILogger logger, string ownerPath, int count, string problem, double seconds);

    [LoggerMessage(EventId = 23, EventName = "audit_owner_retake", Level = LogLevel.Warning,
        Message = "taking the owner record {OwnerPath} again: written, and read back in {WaitSeconds} s before "
            + "anything more is written (AUD-13)")]
    private static partial void LogOwnerRetake(ILogger logger, string ownerPath, double waitSeconds);

    [LoggerMessage(EventId = 24, EventName = "audit_owner_record_recovered", Level = LogLevel.Information,
        Message = "the owner record {OwnerPath} can be read and written again, after {Count} failures in a row; "
            + "watching it from the start (AUD-13)")]
    private static partial void LogOwnerRecordRecovered(ILogger logger, string ownerPath, int count);

    [LoggerMessage(EventId = 25, EventName = "audit_owner_lost", Level = LogLevel.Warning,
        Message = "not ready: {Reason}")]
    private static partial void LogOwnerLost(ILogger logger, string reason);

    [LoggerMessage(EventId = 26, EventName = "audit_owner_rejoined", Level = LogLevel.Information,
        Message = "holds the owner record {OwnerPath} again: read the chain again from the last line of {LogPath} on "
            + "disk and wrote gateway_start at seq {Seq} (AUD-13)")]
    private static partial void LogOwnerRejoined(ILogger logger, string ownerPath, string logPath, long seq);

    [LoggerMessage(EventId = 27, EventName = "audit_lock_failed", Level = LogLevel.Warning,
        Message = "{What} ({Count} failures in a row, the last: {Problem}); still not ready, trying again every "
            + "{Seconds} s; logged once until then (AUD-13)")]
    private static partial void LogLockFailed(ILogger logger, string what, int count, string problem, double seconds);

    [LoggerMessage(EventId = 28, EventName = "audit_lock_recovered", Level = LogLevel.Information,
        Message = "the audit folder {Folder} and its lock file can be used again, after {Count} failures in a row "
            + "(AUD-13)")]
    private static partial void LogLockRecovered(ILogger logger, string folder, int count);

    [LoggerMessage(EventId = 29, EventName = "audit_chain_lost", Level = LogLevel.Error,
        Message = "the audit log files in {Folder} no longer hold the chain this gateway had open (instance_id "
            + "{InstanceId}): they are gone or empty, so a new chain starts there (section 7.5); {Synced}. Only "
            + "anchors show the loss (VER-3), and only of entries that were forced to disk and anchored before the "
            + "files went: {Detection}")]
    private static partial void LogChainLost(
        ILogger logger, string folder, string instanceId, string synced, string detection);

    [LoggerMessage(EventId = 30, EventName = "audit_owner_own_record_from_before", Level = LogLevel.Warning,
        Message = "the owner record {OwnerPath} holds this gateway's own record from before it stopped writing (boot "
            + "ID {BootId}), which may lie over another gateway's takeover; not ready until it has not changed for "
            + "{Seconds} s (AUD-13)")]
    private static partial void LogOwnRecordFromBefore(ILogger logger, string ownerPath, Guid bootId, double seconds);

    [LoggerMessage(EventId = 31, EventName = "audit_written_while_unsure", Level = LogLevel.Warning,
        Message = "the last line on disk in {Folder} (seq {Seq}) is not the last one this gateway knows it wrote (seq "
            + "{OwnSeq}): another gateway may have written while this one's owner record was in doubt; writing "
            + "gateway_start before anything more (AUD-13)")]
    private static partial void LogWrittenWhileUnsure(ILogger logger, string folder, long seq, long ownSeq);

    [LoggerMessage(EventId = 32, EventName = "audit_folder_gone", Level = LogLevel.Warning,
        Message = "the audit folder {Folder} is gone or was replaced (removed or renamed while the gateway ran, and "
            + "perhaps created again): not ready until this gateway has taken the lock and the owner record again, "
            + "which creates the folder if it is not there, and then it reads the chain from what is there; logged "
            + "once until the chain is open again (AUD-13, section 7.5)")]
    private static partial void LogFolderGone(ILogger logger, string folder);

    [LoggerMessage(EventId = 33, EventName = "audit_chain_refused", Level = LogLevel.Error,
        Message = "not ready: {Reason}; trying again every {Seconds} s")]
    private static partial void LogChainRefused(ILogger logger, string reason, double seconds);

    // A partly written line moved aside (AUD-12), in the chain of that generation (_chainGeneration).
    private readonly record struct MovedPartial(string PartialFile, long PartialBytes, long Generation);

    // Section 7.5: what an opening of the chain found (ReadChainChange), applied once the log file is open and checked
    // (CommitChain): the generation of the chain it opens, whether that is a new chain, the seq to name in an owed
    // fsync_failed when nothing of that chain was synced (FsyncFailedEntry), and the chain this writer had open that
    // is lost, if any (its instance_id, the last seq this writer had forced to disk in it, if any, and whether the new
    // chain keeps that instance_id); or why the chain on disk keeps the writer not ready (Refusal), when nothing else
    // of it is to be applied.
    private readonly record struct ChainChange(
        long Generation,
        bool NewGeneration,
        long? LastSeqAtStart,
        string? LostInstanceId,
        long? LostSyncedSeq,
        bool KeepsLostInstanceId,
        string? Refusal)
    {
        // A partial line moved in a chain before a new one names a file of that chain, and goes with it.
        public bool Drops(MovedPartial moved) => NewGeneration && moved.Generation < Generation;
    }

    // Section 7.5: the failures in a row of each step on the owner record while the writer waits for it or takes it.
    private sealed class OwnerStepErrors
    {
        private readonly int[] _counts = new int[Enum.GetValues<AuditOwnerOperation>().Length];

        // One more failure of the step; the count in a row.
        public int Failed(AuditOwnerOperation step)
        {
            ref var count = ref _counts[(int)step];
            if (count < int.MaxValue)
            {
                count++;
            }

            return count;
        }

        // The step succeeded; the failures in a row it ends.
        public int Worked(AuditOwnerOperation step)
        {
            var count = _counts[(int)step];
            _counts[(int)step] = 0;
            return count;
        }
    }

    // An entry of the writer's own is made by the background task, which checks the fence count only for queued ones.
    private sealed class PendingEntry(JsonObject fields, long fence = 0, bool isLast = false)
    {
        public JsonObject Fields { get; } = fields;

        /// <summary>The writer's fence count (section 7.5), read by the append before it found the writer ready.
        /// </summary>
        public long Fence { get; } = fence;

        /// <summary>The entry of <see cref="AppendLastAsync"/>.</summary>
        public bool IsLast { get; } = isLast;

        public TaskCompletionSource<AuditAppendResult> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
