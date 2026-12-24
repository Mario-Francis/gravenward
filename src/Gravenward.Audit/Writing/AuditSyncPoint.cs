namespace Gravenward.Audit.Writing;

/// <summary>
/// The newest entry the writer has forced to disk (AUD-10), which is what an anchor may name (ANC-2, ANC-6).
/// <see cref="Timestamp"/> is the entry's <c>ts</c>.
/// </summary>
public sealed record AuditSyncPoint(string InstanceId, long Seq, string Hash, string Timestamp)
{
    /// <summary>
    /// Which chain of the writer the entry is in: 0 for the first chain it opens, and one higher for each new chain it
    /// starts after that, as when the log files of its chain are gone (section 7.5). A new chain may keep the
    /// <c>instance_id</c> (an unfinished first start), and its <c>seq</c> start again at 0, so two points compare by
    /// <c>seq</c> only when both this and <see cref="InstanceId"/> are the same.
    /// </summary>
    public long Generation { get; init; }
}
