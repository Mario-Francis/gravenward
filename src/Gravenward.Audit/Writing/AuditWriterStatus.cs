namespace Gravenward.Audit.Writing;

public enum AuditWriterStatus
{
    /// <summary><see cref="AuditWriter.Start"/> has not been called.</summary>
    NotStarted,

    /// <summary>Taking the lock and reading the folder.</summary>
    Starting,

    /// <summary>
    /// The audit lock is held elsewhere (AUD-13), by another process or another writer in this one, or the folder, the
    /// lock file or the check of the lock fails with a file system error just now (as on an SMB mount that
    /// reconnects); the writer tries again every second for as long as it takes, and logs once after 30 errors in a row
    /// (section 7.5).
    /// </summary>
    WaitingForLock,

    /// <summary>
    /// The lock is held, but the owner record (<c>gravenward.owner</c>, section 7.5) holds another gateway's record,
    /// perhaps on another host, where operating-system locks may not reach, or cannot be read or written just now. The
    /// writer reads it every second and takes the folder over only once it has not changed for 30 seconds by the
    /// writer's own clock: it writes its own record, waits two heartbeat intervals and reads it back, and opens the
    /// chain only if it is still its own (AUD-13). A failed read or write is tried again at the next read, and the 30
    /// seconds then start again from the next good read; the writer never gives up, and logs once after 30 failures in
    /// a row. A writer that held the folder is here too once it has found another gateway's record (or none, or bytes
    /// that are not its own) when it read its record back: it stopped writing at once and waits as a starting gateway
    /// does, and once it has taken the record again it reads the chain again from the last line on disk, as a start
    /// does, and writes <c>gateway_start</c> before any queued entry. Appends are answered
    /// <see cref="AuditAppendStatus.NotReady"/> meanwhile, and so is every entry queued before it stopped.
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
    /// record's heartbeat goes on. A heartbeat of the owner record that failed, or that took a heartbeat interval or
    /// more (long enough to have written over another gateway's takeover), faults the writer too; after the slow one it
    /// takes the record again before it writes: it writes the record, waits two intervals and reads it back, and
    /// recovers the folder from the last line on disk, writing <c>gateway_start</c> first when that line is not the
    /// last one it wrote (another gateway wrote meanwhile). Finding another gateway's record at a heartbeat makes it
    /// <see cref="WaitingForOwner"/>. A reopening of the chain, after a fault or after the writer took the folder
    /// again (section 7.5), applies the start rules as a fresh start does, and is here too, logging
    /// <c>audit_chain_refused</c>, when it finds a chain that is not the one this writer had open: one with another
    /// <c>instance_id</c> (as the Restart rule refuses a last line with another <c>instance_id</c>), or one that ends
    /// before the last entry this writer had forced to disk (cut back, or put back from an older copy). The folder is
    /// left as it is, no new chain is started and nothing is written, and the writer reads it again at each retry; it
    /// is ready again once an operator has moved the folder's contents aside, when the retry finds the folder empty
    /// and starts a new chain there (and logs <c>audit_chain_lost</c>, an error line, for the chain that is gone).
    /// </summary>
    Faulted,

    /// <summary>
    /// The folder holds what the startup checks refuse (a changed entry, or missing pieces such as log files without
    /// <c>instance_id</c>, section 7.5), the file system does not enforce the lock (a second open in this process was
    /// not refused, a fixed property of the file system, so trying again would not change it), or the last log file
    /// number has been reached; nothing more is written and the writer does not try again. A lock taken stays held.
    /// Errors that can pass do not fail the writer: a lock or folder that cannot be used just now keeps it
    /// <see cref="WaitingForLock"/>, and the owner record keeps it <see cref="WaitingForOwner"/>. Log files that are
    /// gone do not either: every reopening applies the start rules, which start a new chain in an empty folder or
    /// finish an unfinished first start (deleted logs are detected by anchors, VER-3), and a reopening that finds
    /// another chain keeps the writer <see cref="Faulted"/>, to read the folder again.
    /// </summary>
    Failed,

    /// <summary>The writer has been disposed.</summary>
    Stopped,
}
