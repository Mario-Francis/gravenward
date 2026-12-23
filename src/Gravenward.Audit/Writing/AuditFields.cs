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

    /// <summary>AUD-12: a partly written last line was moved aside.</summary>
    public const string ChainRecovered = "chain_recovered";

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

    /// <summary>The fields the writer adds to every entry; a caller must not supply them.</summary>
    public static IReadOnlyList<string> Reserved { get; } = [Version, Seq, Timestamp, InstanceId, PrevHash, Hash];
}
