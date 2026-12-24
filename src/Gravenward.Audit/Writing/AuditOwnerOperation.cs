namespace Gravenward.Audit.Writing;

/// <summary>What the writer is about to do with the owner record (section 7.5), for a test seam.</summary>
internal enum AuditOwnerOperation
{
    /// <summary>Reads the record: before a heartbeat, while waiting for another's, or before removing it.</summary>
    Read,

    /// <summary>Creates the record where there is none.</summary>
    Create,

    /// <summary>Writes the record in place: a heartbeat, or a takeover of another gateway's.</summary>
    Write,

    /// <summary>Removes the record at a stop.</summary>
    Remove,
}
