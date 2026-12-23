namespace Gravenward.Audit.Writing;

public sealed class AuditWriterOptions
{
    /// <summary>The audit folder (<c>GRAVENWARD_AUDIT_DIR</c>). It is created if it does not exist.</summary>
    public required string Folder { get; init; }

    public required AuditGatewayStart GatewayStart { get; init; }

    /// <summary>The UTC clock for <c>ts</c> (AUD-14) and the lock retry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Operating log lines (not the audit log): lock waits and why the writer is not ready. Never entry contents.
    /// </summary>
    public TextWriter Log { get; init; } = TextWriter.Null;

    // Test seams. The capacity has no setting (proposal 6).
    internal int QueueCapacity { get; init; } = AuditWriter.QueueCapacity;

    internal TimeSpan LockRetryInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>The most queued entries written in one write.</summary>
    internal int MaxBatchEntries { get; init; } = AuditWriter.DefaultMaxBatchEntries;

    /// <summary>Opens a log file for appending; null opens the real file.</summary>
    internal Func<string, Stream>? OpenLog { get; init; }

    /// <summary>
    /// Opens the lock file, both to take the lock and to check that a second open is refused (AUD-13); null takes the
    /// real exclusive lock.
    /// </summary>
    internal Func<string, FileStream>? OpenLock { get; init; }
}
