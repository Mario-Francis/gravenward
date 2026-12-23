namespace Gravenward.Audit.Writing;

public enum AuditWriterStatus
{
    /// <summary><see cref="AuditWriter.Start"/> has not been called.</summary>
    NotStarted,

    /// <summary>Taking the lock and reading the folder.</summary>
    Starting,

    /// <summary>
    /// The audit lock is held elsewhere (AUD-13), by another process or another writer in this one; the writer tries
    /// again every second.
    /// </summary>
    WaitingForLock,

    /// <summary>
    /// The lock is held, the chain is open and the last write succeeded. Readiness also needs
    /// <see cref="AuditWriterState.QueueFull"/> to be false.
    /// </summary>
    Ready,

    /// <summary>
    /// The folder could not be used, the lock is not enforced, or a write failed; nothing more is written. A lock
    /// taken stays held.
    /// </summary>
    Failed,

    /// <summary>The writer has been disposed.</summary>
    Stopped,
}
