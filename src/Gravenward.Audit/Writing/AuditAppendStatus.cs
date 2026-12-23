namespace Gravenward.Audit.Writing;

public enum AuditAppendStatus
{
    /// <summary>The line was written to the open file (and flushed to the operating system).</summary>
    Written,

    /// <summary>
    /// The queue was full, so nothing was queued (AUD-9). The writer is then not ready until it has written successfully
    /// and the queue is below half full (section 7.5).
    /// </summary>
    QueueFull,

    /// <summary>The writer is not ready yet, for example while it waits for the lock.</summary>
    NotReady,

    /// <summary>The writer has failed (AUD-9); nothing is written any more.</summary>
    Failed,

    /// <summary>The writer has been disposed.</summary>
    Stopped,

    /// <summary>
    /// The entry has no canonical form (section 7.3), for example it holds a null or a fraction, or its line would be
    /// longer than <see cref="AuditWriter.MaxLineBytes"/>. Nothing was written and the writer stays ready.
    /// </summary>
    InvalidEntry,
}
