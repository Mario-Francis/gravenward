namespace Gravenward.Audit.Writing;

/// <summary>
/// The end of a log file: its length, the length up to and including its last LF, and the last complete line without
/// its LF when <see cref="Status"/> is <see cref="LastLineStatus.Ok"/>. Bytes after the last LF are a partly written
/// line (AUD-12).
/// </summary>
internal readonly record struct LogTail(LastLineStatus Status, long Length, long CompleteLength, byte[] LastLine)
{
    public long PartialBytes => Length - CompleteLength;
}
