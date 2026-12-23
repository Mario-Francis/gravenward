namespace Gravenward.Audit.Writing;

public enum AuditAppendStatus
{
    /// <summary>
    /// The line was written to the open file and flushed to the operating system. It is forced to disk within about a
    /// second (AUD-10); <see cref="AuditWriter.LastSynced"/> says how far that has got.
    /// </summary>
    Written,

    /// <summary>
    /// The queue was full, so nothing was queued (AUD-9). The writer is then not ready until it has written successfully
    /// and the queue is below half full (section 7.5).
    /// </summary>
    QueueFull,

    /// <summary>The writer is not ready yet, for example while it waits for the lock.</summary>
    NotReady,

    /// <summary>
    /// The writer cannot write (AUD-9): it is <see cref="AuditWriterStatus.Faulted"/> and trying again, or
    /// <see cref="AuditWriterStatus.Failed"/>. An entry that was being written when a write failed may still be in the
    /// log, as its last complete line: the writer never removes a complete line (AUD-2).
    /// </summary>
    Failed,

    /// <summary>
    /// The writer has been disposed, or its last entry has been handed to <see cref="AuditWriter.AppendLastAsync"/>.
    /// </summary>
    Stopped,

    /// <summary>
    /// The entry has no canonical form (section 7.3), for example it holds a null or a fraction, or its line would be
    /// longer than <see cref="AuditWriter.MaxLineBytes"/>. Nothing was written and the writer stays ready.
    /// </summary>
    InvalidEntry,

    /// <summary>
    /// The entry was handed to <see cref="AuditWriter.AppendDroppableAsync"/> while the queue held at least 90% of its
    /// capacity, so it was not queued but counted (section 7.7). The count goes into the next <c>denies_dropped</c>
    /// entry. The writer stays ready.
    /// </summary>
    Dropped,
}
