namespace Gravenward.Audit.Writing;

/// <summary>Member names of audit entries (section 7.2).</summary>
public static class AuditFields
{
    public const string Version = "v";
    public const string Seq = "seq";
    public const string Timestamp = "ts";
    public const string InstanceId = "instance_id";
    public const string Type = "type";
    public const string PrevHash = "prev_hash";
    public const string Hash = "hash";

    public const string ChainStart = "chain_start";
    public const string GatewayStart = "gateway_start";

    /// <summary>OPS-3: the last entry of a run that stopped cleanly; common fields only.</summary>
    public const string GatewayStop = "gateway_stop";

    /// <summary>
    /// Section 7.7: deny decision entries were dropped while the queue was at least 90% full; <see cref="Count"/> says how
    /// many since the last such entry.
    /// </summary>
    public const string DeniesDropped = "denies_dropped";

    /// <summary><c>denies_dropped</c>: how many entries were dropped, a positive integer.</summary>
    public const string Count = "count";

    /// <summary>
    /// The writer recovered (section 7.6): a partly written last line was moved aside (AUD-12), or it recovered from a
    /// failed fsync; <see cref="Reason"/> says which.
    /// </summary>
    public const string ChainRecovered = "chain_recovered";

    /// <summary><c>chain_recovered</c>: <see cref="PartialLineReason"/> or <see cref="FsyncFailedReason"/>.</summary>
    public const string Reason = "reason";

    /// <summary><c>chain_recovered</c> reason: a partly written last line was moved aside (AUD-12).</summary>
    public const string PartialLineReason = "partial_line";

    /// <summary>
    /// <c>chain_recovered</c> reason: the writer recovered from a fault that included a failed fsync, so entries written
    /// after <see cref="LastSyncedSeq"/> may not be on disk (section 7.6).
    /// </summary>
    public const string FsyncFailedReason = "fsync_failed";

    /// <summary>
    /// <c>chain_recovered</c> with reason <c>fsync_failed</c>: the seq of the last entry known to be on disk before the
    /// failure.
    /// </summary>
    public const string LastSyncedSeq = "last_synced_seq";

    /// <summary>AUD-7: the first entry of a new log file.</summary>
    public const string FileRotated = "file_rotated";

    /// <summary><c>file_rotated</c>: the name of the file before, without its folder.</summary>
    public const string OldFile = "old_file";

    /// <summary><c>file_rotated</c>: the hash of the last entry in the file before, which is also its prev_hash.</summary>
    public const string OldLastHash = "old_last_hash";

    /// <summary><c>chain_recovered</c>: the name of the file that holds the moved bytes, without its folder.</summary>
    public const string PartialFile = "partial_file";

    /// <summary><c>chain_recovered</c>: how many bytes were moved.</summary>
    public const string PartialBytes = "partial_bytes";

    /// <summary>
    /// ANC-4: an anchor was handed to the OpenTelemetry exporter. Emitted, not sent: delivery is never confirmed. It
    /// names the anchored entry in <see cref="AnchorSeq"/>, <see cref="AnchorHash"/> and <see cref="AnchorTs"/>.
    /// </summary>
    public const string AnchorEmitted = "anchor_emitted";

    /// <summary><c>anchor_emitted</c>: the anchored entry's <c>seq</c>.</summary>
    public const string AnchorSeq = "anchor_seq";

    /// <summary><c>anchor_emitted</c>: the anchored entry's <c>hash</c>.</summary>
    public const string AnchorHash = "anchor_hash";

    /// <summary><c>anchor_emitted</c>: the anchored entry's <c>ts</c>.</summary>
    public const string AnchorTs = "anchor_ts";

    /// <summary>The fields the writer adds to every entry; a caller must not supply them.</summary>
    public static IReadOnlyList<string> Reserved { get; } = [Version, Seq, Timestamp, InstanceId, PrevHash, Hash];
}
