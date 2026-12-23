using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

// What AuditFolder.Inspect found: an empty folder, a first start to finish, a chain to continue, or a problem that keeps
// the writer not ready.
internal sealed record AuditFolderInspection(
    string? Problem,
    string? InstanceId,
    string? LogPath,
    long NextSeq,
    string? PrevHash,
    bool IsUnfinishedFirstStart = false)
{
    public static AuditFolderInspection Empty { get; } = new(null, null, null, 0, null);

    public bool IsEmpty => Problem is null && InstanceId is null;

    public static AuditFolderInspection Failed(string problem) => new(problem, null, null, 0, null);

    // Section 7.5: instance_id is there but no entry is, so the chain starts at seq 0 in the first log file.
    public static AuditFolderInspection UnfinishedFirstStart(string instanceId, string logPath) =>
        new(null, instanceId, logPath, 0, EntryHash.ZeroHash, IsUnfinishedFirstStart: true);

    public static AuditFolderInspection Continue(string instanceId, string logPath, long nextSeq, string prevHash) =>
        new(null, instanceId, logPath, nextSeq, prevHash);
}
