using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T11: a folder the writer cannot continue keeps it not ready, with a reason, and is left as it was (section 7.5). T12
// recovers a partly written last line and an empty highest file (AuditRecoveryTests), but a complete line that fails its
// checks is a changed entry, not a crash, and still keeps the writer not ready, as does an empty highest file whose file
// before it is missing or holds no complete line (section 7.6).
public sealed class AuditWriterFolderTests : IDisposable
{
    private const string _otherInstanceId = "0f8fad5b-d9cb-469f-a165-70867728950e";

    private readonly TestAuditFolder _folder = new();
    private readonly TestLog _log = new();

    public void Dispose()
    {
        _folder.Dispose();
        _log.Dispose();
        GC.SuppressFinalize(this);
    }

    // An audit folder that is not there is created, outside Windows for its owner and group only (0750, less the
    // umask), and the folders on its path with it.
    [Fact]
    public async Task MissingFolderIsCreatedForItsOwnerAndGroupOnly()
    {
        var audit = _folder.PathOf(Path.Combine("parent", "audit"));
        await using (var writer = await TestWriters.StartAsync(TestWriters.Options(audit)))
        {
            Assert.True(writer.State.IsReady);
        }

        Assert.Equal("chain_start,gateway_start", Types(ReadFolderChain(audit)));
        if (!OperatingSystem.IsWindows())
        {
            const UnixFileMode notAllowed = UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite
                | UnixFileMode.OtherExecute;
            const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            foreach (var folder in new[] { audit, Path.GetDirectoryName(audit)! })
            {
                var mode = File.GetUnixFileMode(folder);
                Assert.Equal(owner, mode & owner);
                Assert.Equal(UnixFileMode.None, mode & notAllowed);
            }
        }
    }

    [Fact]
    public async Task ChangedLastLineKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var bytes = _folder.ReadBytes("audit-000001.jsonl");
        var text = Encoding.UTF8.GetString(bytes).Replace("\"commit\":\"", "\"commit\":\"x", StringComparison.Ordinal);
        _folder.WriteBytes("audit-000001.jsonl", Encoding.UTF8.GetBytes(text));

        var reason = await FailedStartAsync();

        Assert.Contains("is not a valid entry (HashMismatch)", reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReSpacedLastLineKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var text = Encoding.UTF8.GetString(_folder.ReadBytes("audit-000001.jsonl"));
        _folder.WriteBytes("audit-000001.jsonl", Encoding.UTF8.GetBytes(text.Replace("\n", "\r\n", StringComparison.Ordinal)));

        var reason = await FailedStartAsync();

        Assert.Contains("(NotCanonical)", reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EmptyLastLineKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.AppendBytes("audit-000001.jsonl", "\n"u8.ToArray());

        var reason = await FailedStartAsync();

        Assert.Contains("(BadJson, InvalidJson)", reason, StringComparison.Ordinal);
    }

    // AUD-12 moves only a partly written line: the changed line before it is still checked, and nothing is moved.
    [Fact]
    public async Task ChangedLastLineBeforeAPartlyWrittenLineKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var text = Encoding.UTF8.GetString(_folder.ReadBytes("audit-000001.jsonl"))
            .Replace("\"commit\":\"", "\"commit\":\"x", StringComparison.Ordinal);
        _folder.WriteBytes("audit-000001.jsonl", Encoding.UTF8.GetBytes(text + "{\"type\":\"te"));

        var reason = await FailedStartAsync();

        Assert.Contains("is not a valid entry (HashMismatch)", reason, StringComparison.Ordinal);
        Assert.Equal("audit-000001.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // A partly written line is never longer than a whole line, so more bytes than that after the last LF are not one.
    [Fact]
    public async Task MoreBytesAfterTheLastLfThanALineCanHoldKeepTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var tail = new byte[AuditWriter.MaxLineBytes + 1];
        tail.AsSpan().Fill((byte)'x');
        _folder.AppendBytes("audit-000001.jsonl", tail);

        var reason = await FailedStartAsync();

        Assert.Contains("more than 1048576 bytes follow the last LF of", reason, StringComparison.Ordinal);
        Assert.Contains("too many for a partly written line (AUD-12)", reason, StringComparison.Ordinal);
    }

    // Section 7.6: an empty highest file goes on from the file before it, recovered first if it ends in part of a line
    // (AuditRecoveryTests), but a changed last line there is a changed entry, not a crash, whatever follows it. Nothing
    // is moved.
    [Theory]
    [InlineData("")]
    [InlineData("{\"type\":\"te")]
    public async Task EmptySecondLogFileAfterAChangedFirstFileKeepsTheWriterNotReady(string partial)
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var text = Encoding.UTF8.GetString(_folder.ReadBytes("audit-000001.jsonl"))
            .Replace("\"commit\":\"", "\"commit\":\"x", StringComparison.Ordinal);
        _folder.WriteBytes("audit-000001.jsonl", Encoding.UTF8.GetBytes(text + partial));
        _folder.WriteBytes("audit-000002.jsonl", []);

        var reason = await FailedStartAsync();

        Assert.Contains("audit-000002.jsonl is empty and the chain cannot continue from the file before it", reason, StringComparison.Ordinal);
        Assert.EndsWith("audit-000001.jsonl is not a valid entry (HashMismatch)", reason, StringComparison.Ordinal);
        Assert.Equal("audit-000001.jsonl,audit-000002.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // Owner-required (section 7.6, empty highest file): "If the file before it is missing, the gateway stays not
    // ready." The file before is the one numbered one lower; an older file is never used in its place, even when its
    // last entry is valid.
    [Fact]
    public async Task EmptyHighestLogFileWhosePreviousFileIsMissingKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-000003.jsonl");
        _folder.WriteBytes("audit-000007.jsonl", []);

        var reason = await FailedStartAsync();

        Assert.Contains(
            $"audit-000007.jsonl is empty and the file before it, {_folder.PathOf("audit-000006.jsonl")}, is missing, so the chain cannot continue (section 7.6)",
            reason,
            StringComparison.Ordinal);
        Assert.Equal("audit-000003.jsonl,audit-000007.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // Section 7.6: the file before an empty highest file must hold the entry file_rotated links to. Empty, or holding only
    // part of a line, it holds none; the writer is not ready and moves nothing.
    [Theory]
    [InlineData("", "audit-000002.jsonl is empty")]
    [InlineData("{\"hash\":\"0f8f", "audit-000002.jsonl holds no complete line")]
    public async Task EmptyHighestLogFileWhosePreviousFileHoldsNoCompleteLineKeepsTheWriterNotReady(string contents, string expected)
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.WriteText("audit-000002.jsonl", contents);
        _folder.WriteBytes("audit-000003.jsonl", []);

        var reason = await FailedStartAsync();

        Assert.Contains(
            "audit-000003.jsonl is empty and the chain cannot continue from the file before it: ",
            reason,
            StringComparison.Ordinal);
        Assert.EndsWith(expected, reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OverlongLastLineKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var line = new byte[AuditWriter.MaxLineBytes + 2];
        line.AsSpan().Fill((byte)'x');
        line[^1] = (byte)'\n';
        _folder.AppendBytes("audit-000001.jsonl", line);

        var reason = await FailedStartAsync();

        Assert.Contains("is longer than 1048576 bytes", reason, StringComparison.Ordinal);
    }

    // Section 7.5: the last line is a valid entry that links to the chain, but of another instance.
    [Fact]
    public async Task LastLineWithADifferentInstanceIdKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        var last = ReadChain(_folder.FirstLogPath)[^1];
        var foreign = new JsonObject
        {
            ["v"] = 1,
            ["seq"] = Number(last, "seq") + 1,
            ["ts"] = "2026-12-20T12:00:00.000Z",
            ["instance_id"] = _otherInstanceId,
            ["type"] = "gateway_start",
            ["prev_hash"] = Text(last, "hash"),
        };
        var line = EntryHash.WriteLine(foreign, out _);
        Assert.Equal(AuditLineStatus.Ok, EntryHash.CheckLine(line, out _));
        _folder.AppendBytes("audit-000001.jsonl", [.. line, (byte)'\n']);

        var reason = await FailedStartAsync();

        Assert.Contains("does not have the instance_id in instance_id", reason, StringComparison.Ordinal);
    }

    // The same mismatch seen from the other side: instance_id was replaced.
    [Fact]
    public async Task InstanceIdFileOfAnotherInstanceKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.WriteText("instance_id", _otherInstanceId + "\n");

        var reason = await FailedStartAsync();

        Assert.Contains("does not have the instance_id in instance_id", reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("0F8FAD5B-D9CB-469F-A165-70867728950E\n")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950e")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950e\r\n")]
    [InlineData("{0f8fad5b-d9cb-469f-a165-70867728950e}\n")]
    [InlineData("not a uuid at all, but 37 bytes long\n")]
    [InlineData("")]
    public async Task InstanceIdFileThatIsNotAUuidKeepsTheWriterNotReady(string contents)
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.WriteText("instance_id", contents);

        var reason = await FailedStartAsync();

        Assert.Contains("does not hold a lowercase UUID followed by LF", reason, StringComparison.Ordinal);
    }

    // Section 7.5, missing pieces: never a new chain that would hide a deleted log. An instance_id beside no log file,
    // or beside only an empty first one, is an unfinished first start instead (AuditWriterStartTests).
    [Fact]
    public async Task LogFilesWithoutInstanceIdKeepTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Delete("instance_id");

        var reason = await FailedStartAsync();

        Assert.Contains("has audit log files but no instance_id file", reason, StringComparison.Ordinal);
        Assert.Equal("audit-000001.jsonl,gravenward.lock", Joined(_folder.FileNames()));
    }

    // Without instance_id even an empty first log file is not a first start to finish.
    [Fact]
    public async Task EmptyFirstLogFileWithoutInstanceIdKeepsTheWriterNotReady()
    {
        _folder.WriteBytes("audit-000001.jsonl", []);

        var reason = await FailedStartAsync();

        Assert.Contains("has audit log files but no instance_id file", reason, StringComparison.Ordinal);
        Assert.Equal("audit-000001.jsonl,gravenward.lock", Joined(_folder.FileNames()));
    }

    // Sections 7.5 and 7.6: an empty or cut-off highest-numbered file goes on from the file before it
    // (AuditRecoveryTests); with no file before it, the writer is not ready and nothing is moved. Only the first file
    // alone is an unfinished first start.
    [Theory]
    [InlineData("")]
    [InlineData("{\"hash\":\"0f8f")]
    public async Task EmptyOrCutOffSecondLogFileAloneKeepsTheWriterNotReady(string contents)
    {
        _folder.WriteText("instance_id", _otherInstanceId + "\n");
        _folder.WriteText("audit-000002.jsonl", contents);

        var reason = await FailedStartAsync();

        var expected = contents.Length == 0 ? "audit-000002.jsonl is empty" : "audit-000002.jsonl holds no complete line";
        Assert.Contains(
            $"{expected} and the file before it, {_folder.FirstLogPath}, is missing, so the chain cannot continue (section 7.6)",
            reason,
            StringComparison.Ordinal);
        Assert.Equal("audit-000002.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // An empty first log file beside another log file is not an unfinished first start, even when the other file holds
    // a chain the writer could continue.
    [Fact]
    public async Task InstanceIdWithAnEmptyFirstLogFileAndAnotherLogFileKeepsTheWriterNotReady()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        _folder.Move("audit-000001.jsonl", "audit-000002.jsonl");
        _folder.WriteBytes("audit-000001.jsonl", []);

        var reason = await FailedStartAsync();

        Assert.Contains("audit-000001.jsonl is empty but the folder has other audit log files", reason, StringComparison.Ordinal);
        Assert.Equal("audit-000001.jsonl,audit-000002.jsonl,gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    // An instance_id that cannot be read is never finished as a first start.
    [Theory]
    [InlineData("0F8FAD5B-D9CB-469F-A165-70867728950E\n")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950e")]
    [InlineData("")]
    public async Task InstanceIdFileThatIsNotAUuidWithNoLogFileKeepsTheWriterNotReady(string contents)
    {
        _folder.WriteText("instance_id", contents);

        var reason = await FailedStartAsync();

        Assert.Contains("does not hold a lowercase UUID followed by LF", reason, StringComparison.Ordinal);
        Assert.Equal("gravenward.lock,instance_id", Joined(_folder.FileNames()));
    }

    [Fact]
    public async Task FailedWriterRefusesAppendsAndLogsWhy()
    {
        _folder.WriteText("instance_id", "not a uuid\n");
        await using var writer = await TestWriters.StartAsync(
            TestWriters.Options(_folder.Root, log: _log),
            AuditWriterStatus.Failed);

        var result = await writer.AppendAsync(new JsonObject { ["type"] = "test" }, TestContext.Current.CancellationToken);

        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.Failed), result);
        var line = Assert.Single(_log.Lines);
        Assert.Equal($"not ready: {writer.State.Reason}", line);
    }

    // Section 7.5: a process that cannot get the lock retries every second and stays not ready. A folder where the lock
    // file cannot be created is not a reason to give up: the writer waits, writes nothing, and starts once the folder
    // is writable again.
    [Fact]
    public async Task ReadOnlyFolderKeepsTheWriterWaitingForTheLockUntilItIsWritable()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes");
        }
        else
        {
            new DirectoryInfo(_folder.Root).UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserExecute;
            if (CanCreateFile(_folder.Root))
            {
                Assert.Skip("This user can write to a read-only folder (root).");
            }
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        await using var writer = new AuditWriter(TestWriters.Options(_folder.Root, log: _log));
        writer.Start();
        await TestWriters.WaitForAsync(
            () => writer.State.Status == AuditWriterStatus.WaitingForLock, () => $"{writer.State}");

        Assert.StartsWith(
            $"cannot open the lock file {_folder.LockPath}: ", writer.State.Reason, StringComparison.Ordinal);
        Assert.False(writer.State.IsReady);
        Assert.False(writer.Started.IsCompleted);
        Assert.Empty(_folder.FileNames());

        if (!OperatingSystem.IsWindows())
        {
            new DirectoryInfo(_folder.Root).UnixFileMode =
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        }

        var state = await writer.Started.WaitAsync(TestWriters.Timeout, cancellationToken);
        Assert.Equal(AuditWriterStatus.Ready, state.Status);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_folder.FirstLogPath)));
        Assert.DoesNotContain(_log.Records, record => record.EventName == "audit_failed");
    }

    // Section 7.5: a file in the folder that cannot be looked up (here the folder cannot be searched, as a share that
    // cannot be reached answers) is not a missing file: Inspect throws rather than taking the folder for one with log
    // files and no instance_id, which it would report as a Problem, and a Problem fails the writer for good. This test
    // checks the inspection only: the writer's own folder check and owner record read fail first in a folder that
    // cannot be searched, and the writer treats an exception of the inspection, as of any step there, as a fault to
    // try again (OpenChainAsync).
    [Fact]
    public async Task InspectThrowsWhenAFileCannotBeLookedUp()
    {
        await TestWriters.RunOnceAsync(_folder.Root);
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes");
        }
        else
        {
            new DirectoryInfo(_folder.Root).UnixFileMode = UnixFileMode.UserRead;
            try
            {
                if (CanLookUp(_folder.InstanceIdPath))
                {
                    Assert.Skip("This user can look up files in a folder it cannot search (root).");
                }

                Assert.Throws<UnauthorizedAccessException>(() => AuditFolder.Inspect(_folder.Root));
                Assert.Throws<UnauthorizedAccessException>(() => AuditFolder.FileExists(_folder.FirstLogPath));
            }
            finally
            {
                new DirectoryInfo(_folder.Root).UnixFileMode =
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            }
        }

        Assert.True(AuditFolder.FileExists(_folder.InstanceIdPath));
        Assert.False(AuditFolder.FileExists(_folder.PathOf("audit-000002.jsonl")));
        Assert.False(AuditFolder.FileExists(_folder.PathOf(Path.Combine("missing", "instance_id"))));
        Assert.Null(AuditFolder.Inspect(_folder.Root).Problem);
    }

    private static bool CanLookUp(string path)
    {
        try
        {
            _ = new FileInfo(path).Length;
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool CanCreateFile(string folder)
    {
        try
        {
            File.WriteAllText(Path.Combine(folder, "probe"), string.Empty);
            File.Delete(Path.Combine(folder, "probe"));
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    // A failed start also leaves the files as they were: nothing is written over a folder the writer cannot continue.
    // The lock and the owner record (section 7.5), which the writer holds until it is disposed, are left out.
    private async Task<string> FailedStartAsync()
    {
        var before = Snapshot();
        await using var writer = await TestWriters.StartAsync(TestWriters.Options(_folder.Root), AuditWriterStatus.Failed);
        Assert.False(writer.State.IsReady);
        Assert.Equal(AuditWriterStatus.Failed, (await writer.Started).Status);
        Assert.Equal(before, Snapshot());
        return writer.State.Reason!;
    }

    private string Snapshot()
    {
        var files = new StringBuilder();
        foreach (var name in _folder.FileNames())
        {
            if (name is not ("gravenward.lock" or "gravenward.owner"))
            {
                files.Append(name).Append(':').Append(Convert.ToHexString(File.ReadAllBytes(_folder.PathOf(name)))).Append(';');
            }
        }

        return files.ToString();
    }
}
