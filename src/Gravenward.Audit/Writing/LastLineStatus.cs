namespace Gravenward.Audit.Writing;

internal enum LastLineStatus
{
    /// <summary>The file has a complete last line, which <see cref="LogTail.LastLine"/> holds.</summary>
    Ok,

    /// <summary>The file is empty, or holds only part of a line.</summary>
    NoCompleteLine,

    /// <summary>The last complete line is longer than <see cref="AuditWriter.MaxLineBytes"/>.</summary>
    TooLong,

    /// <summary>
    /// More than <see cref="AuditWriter.MaxLineBytes"/> bytes follow the last LF, more than a partly written line can
    /// hold (AUD-12).
    /// </summary>
    PartialTooLong,
}
