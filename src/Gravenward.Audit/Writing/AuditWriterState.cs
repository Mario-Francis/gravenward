namespace Gravenward.Audit.Writing;

/// <summary>
/// The writer's state for readiness (OPS-2). <see cref="Reason"/> says why it is <see cref="AuditWriterStatus.Failed"/>,
/// <see cref="AuditWriterStatus.Faulted"/> or waiting, or that the queue is full; it may name files in the audit folder
/// but never holds entry contents. <see cref="QueueFull"/> (section 7.5) is true once an append has found the queue
/// full, until the writer has both written successfully and seen the queue below half full. The status stays
/// <see cref="AuditWriterStatus.Ready"/> meanwhile, because unlike <see cref="AuditWriterStatus.Failed"/> this clears on
/// its own, but the writer is not ready.
/// </summary>
public sealed record AuditWriterState(AuditWriterStatus Status, string? Reason, bool QueueFull = false)
{
    public static AuditWriterState NotStarted { get; } = new(AuditWriterStatus.NotStarted, null);

    public static AuditWriterState Starting { get; } = new(AuditWriterStatus.Starting, null);

    public static AuditWriterState Ready { get; } = new(AuditWriterStatus.Ready, null);

    public static AuditWriterState Stopped { get; } = new(AuditWriterStatus.Stopped, null);

    public bool IsReady => Status == AuditWriterStatus.Ready && !QueueFull;
}
