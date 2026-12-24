namespace Gravenward.Audit.Writing;

/// <summary>What the writer was doing when it took the time or failed (TEL-2).</summary>
public enum AuditOperation
{
    /// <summary>Writing a batch of lines and flushing them to the operating system (AUD-9).</summary>
    Write,

    /// <summary>Forcing the log file to disk (AUD-10).</summary>
    Sync,

    /// <summary>Closing a full log file and starting the next one (AUD-7).</summary>
    Rotate,

    /// <summary>Creating and removing <c>.gravenward-write-check</c> in the folder (OPS-2).</summary>
    WriteCheck,

    /// <summary>Opening the chain at a start, or again after a fault (AUD-12, section 7.6).</summary>
    Recover,
}

/// <summary>
/// Receives the writer's timings and failures for the gateway's metrics (TEL-2). Called on the writer's own background
/// task, never on a caller's; an implementation must be quick and must not throw.
/// </summary>
public interface IAuditWriterMetrics
{
    /// <summary>A <see cref="AuditOperation.Write"/> or <see cref="AuditOperation.Sync"/> that succeeded.</summary>
    void RecordDuration(AuditOperation operation, TimeSpan duration);

    void RecordFailure(AuditOperation operation);
}
