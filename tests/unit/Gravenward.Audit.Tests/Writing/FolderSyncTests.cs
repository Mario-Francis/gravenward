using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12 QA: after a file is created or cut in the audit folder, the folder itself is forced to disk, best effort. On Linux
// it is opened with O_DIRECTORY and O_CLOEXEC, whose values are known here for x64, x86, Arm64 and Arm; elsewhere the
// sync is skipped rather than made with guessed flags. A sync that fails is logged once, naming the step and errno
// only, and the writer goes on.
public sealed class FolderSyncTests : IDisposable
{
    private readonly TestAuditFolder _folder = new();

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void FolderIsSyncedWhereTheSyncIsKnownAndSkippedElsewhere()
    {
        Assert.Equal(
            OperatingSystem.IsLinux() && RuntimeArchitectureIsKnown(),
            AuditFolder.CanSyncDirectory);

        Assert.Null(AuditFolder.SyncDirectory(_folder.Root));
    }

    // O_DIRECTORY: a path that is not a folder is refused when it is opened (ENOTDIR), and a missing one too (ENOENT).
    [Fact]
    public void PathThatIsNotAFolderIsNotSynced()
    {
        if (!AuditFolder.CanSyncDirectory)
        {
            Assert.Skip("The folder sync runs only on Linux on x64, x86, Arm64 and Arm.");
        }

        _folder.WriteText("file", "x");

        Assert.Equal("open failed with errno 20", AuditFolder.SyncDirectory(_folder.PathOf("file")));
        Assert.Equal("open failed with errno 2", AuditFolder.SyncDirectory(_folder.PathOf("missing")));
    }

    // Four folder syncs here: after the owner record (section 7.5), after instance_id, after the first log file and
    // after the rotation's next file. Each fails; only the first is logged, and every entry is still written.
    [Fact]
    public async Task FolderSyncThatFailsIsLoggedOnceAndTheWriterGoesOn()
    {
        var syncs = 0;
        using var log = new TestLog();
        var options = TestWriters.Options(
            _folder.Root,
            log: log,
            rotateBytes: 1000,
            syncFolder: _ =>
            {
                Interlocked.Increment(ref syncs);
                return "fsync failed with errno 5";
            });
        await using (var writer = await TestWriters.StartAsync(options))
        {
            var big = new JsonObject { ["type"] = "big", ["text"] = new string('x', 500) };
            Assert.True((await writer.AppendAsync(big, TestContext.Current.CancellationToken)).IsWritten);
            Assert.True(writer.State.IsReady);
        }

        Assert.Equal(4, Volatile.Read(ref syncs));
        var warning = Assert.Single(log.Records, record => record.Message.Contains("cannot force the folder", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Equal(
            $"cannot force the folder {_folder.Root} to disk (fsync failed with errno 5): "
                + "a file created or cut there may not survive a power loss; logged only once",
            warning.Message);
        Assert.Equal("chain_start,gateway_start,file_rotated,big", Types(ReadFolderChain(_folder.Root)));
    }

    private static bool RuntimeArchitectureIsKnown() =>
        RuntimeInformation.ProcessArchitecture is Architecture.X64 or Architecture.X86 or Architecture.Arm64 or Architecture.Arm;
}
