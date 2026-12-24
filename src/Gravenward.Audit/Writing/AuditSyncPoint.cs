namespace Gravenward.Audit.Writing;

/// <summary>
/// The newest entry the writer has forced to disk (AUD-10), which is what an anchor may name (ANC-2, ANC-6).
/// <see cref="Timestamp"/> is the entry's <c>ts</c>.
/// </summary>
public sealed record AuditSyncPoint(string InstanceId, long Seq, string Hash, string Timestamp)
{
    /// <summary>
    /// Which chain of the writer the entry is in: 0 for the first chain it opens, and one higher for each new chain it
    /// starts after that, when the log files of its chain are gone or empty (section 7.5). A new chain may keep the
    /// <c>instance_id</c> (an unfinished first start, where the folder's <c>instance_id</c> file was left), and its
    /// <c>seq</c> start again, so two points compare by <c>seq</c> only when <see cref="IsSameChainAs"/>.
    /// </summary>
    public long Generation { get; init; }

    /// <summary>
    /// Whether both points are in one chain of the writer, whose <c>seq</c> can be compared: the same
    /// <see cref="Generation"/> and the same <see cref="InstanceId"/>.
    /// </summary>
    public bool IsSameChainAs(AuditSyncPoint other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return IsInChain(other.InstanceId, other.Generation);
    }

    /// <summary>Whether the point is in the chain with this <c>instance_id</c> and generation.</summary>
    internal bool IsInChain(string instanceId, long generation) =>
        Generation == generation && string.Equals(InstanceId, instanceId, StringComparison.Ordinal);
}
