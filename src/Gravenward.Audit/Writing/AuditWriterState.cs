namespace Gravenward.Audit.Writing;

/// <summary>
/// The writer's state for readiness (OPS-2). <see cref="Reason"/> says why it is <see cref="AuditWriterStatus.Failed"/>
/// or waiting; it may name files in the audit folder but never holds entry contents.
/// </summary>
public sealed record AuditWriterState(AuditWriterStatus Status, string? Reason)
{
    public static AuditWriterState NotStarted { get; } = new(AuditWriterStatus.NotStarted, null);

    public static AuditWriterState Starting { get; } = new(AuditWriterStatus.Starting, null);

    public static AuditWriterState Ready { get; } = new(AuditWriterStatus.Ready, null);

    public static AuditWriterState Stopped { get; } = new(AuditWriterStatus.Stopped, null);

    public bool IsReady => Status == AuditWriterStatus.Ready;
}
