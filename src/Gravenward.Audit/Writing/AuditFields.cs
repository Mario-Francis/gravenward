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

    /// <summary>The fields the writer adds to every entry; a caller must not supply them.</summary>
    public static IReadOnlyList<string> Reserved { get; } = [Version, Seq, Timestamp, InstanceId, PrevHash, Hash];
}
