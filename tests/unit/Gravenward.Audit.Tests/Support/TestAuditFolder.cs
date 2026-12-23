namespace Gravenward.Audit.Tests.Support;

internal sealed class TestAuditFolder : IDisposable
{
    public TestAuditFolder()
    {
        Root = Directory.CreateTempSubdirectory("gravenward-audit-tests-").FullName;
    }

    public string Root { get; }

    public string InstanceIdPath => PathOf("instance_id");

    public string LockPath => PathOf("gravenward.lock");

    public string FirstLogPath => PathOf("audit-000001.jsonl");

    public string PathOf(string name) => Path.Combine(Root, name);

    public string ReadText(string name) => File.ReadAllText(PathOf(name));

    public byte[] ReadBytes(string name) => File.ReadAllBytes(PathOf(name));

    public void WriteText(string name, string text) => File.WriteAllText(PathOf(name), text);

    public void WriteBytes(string name, byte[] bytes) => File.WriteAllBytes(PathOf(name), bytes);

    public void AppendBytes(string name, byte[] bytes)
    {
        using var stream = new FileStream(PathOf(name), FileMode.Append, FileAccess.Write);
        stream.Write(bytes);
    }

    public void Delete(string name) => File.Delete(PathOf(name));

    public void Move(string from, string to) => File.Move(PathOf(from), PathOf(to));

    public string[] FileNames() =>
        [.. Directory.GetFiles(Root).Select(path => Path.GetFileName(path)).Order(StringComparer.Ordinal)];

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                // A test may have made it read-only.
                new DirectoryInfo(Root).UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            }

            Directory.Delete(Root, recursive: true);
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
