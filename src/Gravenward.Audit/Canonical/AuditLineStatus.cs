namespace Gravenward.Audit.Canonical;

/// <summary>
/// What <see cref="EntryHash.CheckLine"/> found in one audit line (docs/audit-format.md, "Checking a line").
/// </summary>
public enum AuditLineStatus
{
    /// <summary>The line is the canonical JSON of an entry whose <c>hash</c> matches.</summary>
    Ok,

    /// <summary>
    /// The line is not allowed input or not a JSON object; the <see cref="CanonicalJsonError"/> says why. VER-2
    /// reports it as bad JSON.
    /// </summary>
    BadJson,

    /// <summary>
    /// The line parses, but its bytes are not the canonical form of what it holds, for example when it was re-spaced,
    /// re-ordered or ends in CR. VER-2 reports it as a changed entry.
    /// </summary>
    NotCanonical,

    /// <summary>
    /// The line is canonical but has no top-level <c>hash</c> member. VER-2 reports it as a changed entry.
    /// </summary>
    MissingHash,

    /// <summary>
    /// The line is canonical but its <c>hash</c> is not a string equal to the hash computed from the rest of the entry.
    /// VER-2 reports it as a changed entry.
    /// </summary>
    HashMismatch,
}
