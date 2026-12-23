using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

// What AuditFolder.Inspect found: an empty folder, a first start to finish, a chain to continue, or a problem that keeps
// the writer not ready. PartialBytes > 0: the log file ends in that many bytes of a partly written line, after
// CompleteLength bytes of whole lines (AUD-12). PreviousLogPath: the log file holds no complete line, so the chain goes on
// from the last entry of the file numbered one lower, and the log file's first entry is file_rotated (section 7.6); that
// file too may end in PreviousPartialBytes of a partly written line, after PreviousCompleteLength bytes of whole lines.
internal sealed record AuditFolderInspection(
    string? Problem,
    string? InstanceId,
    string? LogPath,
    long NextSeq,
    string? PrevHash,
    bool IsUnfinishedFirstStart = false,
    long CompleteLength = 0,
    long PartialBytes = 0,
    string? PreviousLogPath = null,
    long PreviousCompleteLength = 0,
    long PreviousPartialBytes = 0)
{
    public static AuditFolderInspection Empty { get; } = new(null, null, null, 0, null);

    public bool IsEmpty => Problem is null && InstanceId is null;

    public static AuditFolderInspection Failed(string problem) => new(problem, null, null, 0, null);

    // Section 7.5: instance_id is there but no entry is, so the chain starts at seq 0 in the first log file.
    public static AuditFolderInspection UnfinishedFirstStart(string instanceId, string logPath, LogTail? tail = null) =>
        new(null, instanceId, logPath, 0, EntryHash.ZeroHash, IsUnfinishedFirstStart: true,
            CompleteLength: tail?.CompleteLength ?? 0, PartialBytes: tail?.PartialBytes ?? 0);

    public static AuditFolderInspection Continue(string instanceId, string logPath, long nextSeq, string prevHash, LogTail tail) =>
        new(null, instanceId, logPath, nextSeq, prevHash, CompleteLength: tail.CompleteLength, PartialBytes: tail.PartialBytes);

    public static AuditFolderInspection ContinueInto(
        string instanceId,
        string logPath,
        long nextSeq,
        string prevHash,
        string previousLogPath,
        LogTail previousTail,
        LogTail tail) =>
        new(null, instanceId, logPath, nextSeq, prevHash, CompleteLength: tail.CompleteLength, PartialBytes: tail.PartialBytes,
            PreviousLogPath: previousLogPath, PreviousCompleteLength: previousTail.CompleteLength,
            PreviousPartialBytes: previousTail.PartialBytes);
}
