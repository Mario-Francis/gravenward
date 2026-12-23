namespace Gravenward.Audit.Writing;

internal enum LastLineStatus
{
    Ok,
    EmptyFile,

    /// <summary>The file does not end with LF: the last line was only partly written (AUD-12).</summary>
    Unterminated,

    TooLong,
}
