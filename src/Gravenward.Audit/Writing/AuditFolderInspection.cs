namespace Gravenward.Audit.Writing;

// What AuditFolder.Inspect found: an empty folder, a chain to continue, or a problem that keeps the writer not ready.
internal sealed record AuditFolderInspection(string? Problem, string? InstanceId, string? LogPath, long NextSeq, string? PrevHash)
{
    public static AuditFolderInspection Empty { get; } = new(null, null, null, 0, null);

    public bool IsEmpty => Problem is null && InstanceId is null;

    public static AuditFolderInspection Failed(string problem) => new(problem, null, null, 0, null);

    public static AuditFolderInspection Continue(string instanceId, string logPath, long nextSeq, string prevHash) =>
        new(null, instanceId, logPath, nextSeq, prevHash);
}
