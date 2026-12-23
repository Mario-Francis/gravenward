namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// An audit folder of its own for a gateway under test (GRAVENWARD_AUDIT_DIR), so hosts never share a lock or a chain.
/// Dispose it after the host.
/// </summary>
internal sealed class TempAuditFolder : IDisposable
{
    public TempAuditFolder()
    {
        Folder = Directory.CreateTempSubdirectory("gravenward-audit-").FullName;
    }

    public string Folder { get; }

    public string FirstLogPath => Path.Combine(Folder, "audit-000001.jsonl");

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        try
        {
            Directory.Delete(Folder, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: a leftover temp folder must not fail the test.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort, as above.
        }
    }
}
