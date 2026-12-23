namespace Gravenward.Audit.Writing;

/// <summary>
/// The newest entry the writer has forced to disk (AUD-10), which is what an anchor may name (ANC-2, ANC-6).
/// <see cref="Timestamp"/> is the entry's <c>ts</c>.
/// </summary>
public sealed record AuditSyncPoint(string InstanceId, long Seq, string Hash, string Timestamp);
