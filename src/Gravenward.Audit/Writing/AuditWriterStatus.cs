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
    /// The lock is held, but the owner record (<c>gravenward.owner</c>, section 7.5) holds another gateway's record,
    /// perhaps on another host, where operating-system locks may not reach. The writer reads it every second and takes
    /// the folder over only once it has not changed for 30 seconds by the writer's own clock: it writes its own record,
    /// waits two heartbeat intervals and reads it back, and opens the chain only if it is still its own (AUD-13).
    /// </summary>
    WaitingForOwner,

    /// <summary>
    /// The lock and the owner record are held, the chain is open, the last write succeeded and the folder is writable.
    /// Readiness also needs <see cref="AuditWriterState.QueueFull"/> to be false.
    /// </summary>
    Ready,

    /// <summary>
    /// A write, a forced write to disk, a rotation or the folder's write check failed (AUD-9). Nothing is written
    /// meanwhile. Every 5 seconds the writer closes the log file, recovers the folder as on a start (AUD-12) and opens it
    /// again; once that succeeds it is <see cref="Ready"/> again, and when the fault included a failed fsync it first
    /// writes <c>chain_recovered</c> with reason <c>fsync_failed</c> (section 7.6). The lock stays held, and the owner
    /// record's heartbeat goes on.
    /// </summary>
    Faulted,

    /// <summary>
    /// The folder could not be used (a changed entry, missing pieces), the lock is not enforced, the last log file
    /// number has been reached, or another gateway has taken the folder over (the owner record no longer holds this
    /// writer's, section 7.5); nothing more is written and the writer does not try again. A lock taken stays held.
    /// </summary>
    Failed,

    /// <summary>The writer has been disposed.</summary>
    Stopped,
}
