using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gravenward.Audit.Writing;

public sealed class AuditWriterOptions
{
    /// <summary>The audit folder (<c>GRAVENWARD_AUDIT_DIR</c>). It is created if it does not exist.</summary>
    public required string Folder { get; init; }

    public required AuditGatewayStart GatewayStart { get; init; }

    /// <summary>
    /// The rotation size (<c>GRAVENWARD_AUDIT_ROTATE_MB</c>, AUD-7) in mebibytes of 1,048,576 bytes, from 1 to
    /// <see cref="AuditWriter.MaxRotateMegabytes"/>.
    /// </summary>
    public int RotateMegabytes { get; init; } = AuditWriter.DefaultRotateMegabytes;

    /// <summary>
    /// The UTC clock for <c>ts</c> (AUD-14), and the timers for the lock retry, syncs, write checks and the owner
    /// record (section 7.5).
    /// </summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// The operating log (not the audit log, TEL-3): lock and owner waits, recovery, rotation and why the writer is not
    /// ready. Never entry contents. A logger that throws never stops the writer.
    /// </summary>
    public ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>Write and sync durations and failures (TEL-2); none when null.</summary>
    public IAuditWriterMetrics? Metrics { get; init; }

    // Test seams. The capacity has no setting (proposal 6).
    internal int QueueCapacity { get; init; } = AuditWriter.QueueCapacity;

    internal TimeSpan LockRetryInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>The most queued entries written in one write.</summary>
    internal int MaxBatchEntries { get; init; } = AuditWriter.DefaultMaxBatchEntries;

    /// <summary>The rotation size in bytes, in place of <see cref="RotateMegabytes"/>; null uses that.</summary>
    internal long? RotateBytes { get; init; }

    /// <summary>How long after a fault the writer tries to recover (proposal 6).</summary>
    internal TimeSpan RetryInterval { get; init; } = AuditWriter.DefaultRetryInterval;

    /// <summary>How often the writer checks that it can create a file in the folder (OPS-2).</summary>
    internal TimeSpan WriteCheckInterval { get; init; } = AuditWriter.DefaultWriteCheckInterval;

    /// <summary>
    /// Section 7.5: how often the holder reads the owner record back and writes it with its counter one higher; 5
    /// seconds. A heartbeat that takes this long or longer, from its read to its forced write, faults the writer until
    /// it has taken the record again, and a takeover reads its record back two of these after writing it.
    /// </summary>
    internal TimeSpan OwnerHeartbeatInterval { get; init; } = AuditWriter.DefaultOwnerHeartbeatInterval;

    /// <summary>
    /// Section 7.5: how long another gateway's owner record must stay unchanged, by this writer's own clock, before it
    /// takes the folder over; 30 seconds. More than three heartbeat intervals, as a live holder can leave its record
    /// unchanged for about two (a takeover's or a retake's wait).
    /// </summary>
    internal TimeSpan OwnerStaleAfter { get; init; } = AuditWriter.DefaultOwnerStaleAfter;

    /// <summary>
    /// How often a writer that waits for another gateway's owner record reads it; every second. A read, create or
    /// write of the record that fails while the writer waits for it or takes it is tried again after this long.
    /// </summary>
    internal TimeSpan OwnerPollInterval { get; init; } = AuditWriter.DefaultOwnerPollInterval;

    /// <summary>The boot ID in the owner record; null makes a new one for each writer.</summary>
    internal Guid? BootId { get; init; }

    /// <summary>
    /// Called on the writer's task just before each read, create, write or removal of the owner record; an exception
    /// it throws is that step's failure. Null does nothing.
    /// </summary>
    internal Action<AuditOwnerOperation>? BeforeOwnerRecord { get; init; }

    /// <summary>
    /// Awaited by an append that has read the writer's fence count and found it ready, before it queues its entry, so
    /// that a test can hold an append there while the writer stops writing and takes the owner record again (section
    /// 7.5). Null does nothing.
    /// </summary>
    internal Func<Task>? AfterAppendSawReady { get; init; }

    /// <summary>How long <see cref="AuditWriter.DisposeAsync"/> waits for the background task to finish.</summary>
    internal TimeSpan StopTimeout { get; init; } = AuditWriter.DefaultStopTimeout;

    /// <summary>Opens a log file for appending; null opens the real file.</summary>
    internal Func<string, Stream>? OpenLog { get; init; }

    /// <summary>
    /// Opens the lock file, both to take the lock and to check that a second open is refused (AUD-13); null takes the
    /// real exclusive lock.
    /// </summary>
    internal Func<string, FileStream>? OpenLock { get; init; }

    /// <summary>Checks that the folder is writable and throws if not; null creates, syncs and deletes a file there.</summary>
    internal Action<string>? CheckWritable { get; init; }

    /// <summary>
    /// Forces a folder's entries to disk after a file is created or cut there, and returns why it could not, or null;
    /// null uses <see cref="AuditFolder.SyncDirectory"/>.
    /// </summary>
    internal Func<string, string?>? SyncFolder { get; init; }
}
