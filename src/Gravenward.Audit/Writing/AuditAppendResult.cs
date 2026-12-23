namespace Gravenward.Audit.Writing;

/// <summary>
/// The outcome of <see cref="AuditWriter.AppendAsync"/>. Anything but <see cref="AuditAppendStatus.Written"/> means the
/// entry is not in the log, which T13 answers with 503 <c>audit_unavailable</c> (AUD-9).
/// </summary>
public readonly record struct AuditAppendResult(AuditAppendStatus Status, long Seq, string? Hash)
{
    public bool IsWritten => Status == AuditAppendStatus.Written;

    public static AuditAppendResult Written(long seq, string hash) => new(AuditAppendStatus.Written, seq, hash);

    public static AuditAppendResult NotWritten(AuditAppendStatus status) => new(status, -1, null);
}
