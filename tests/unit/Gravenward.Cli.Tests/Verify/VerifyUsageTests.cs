using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14: VER-1, VER-4 and VER-5. A file or a folder, exit codes, --json, files left unchanged, and chains written by the
// real writer.
public sealed class VerifyUsageTests : IDisposable
{
    private const string _helpHint = " (see 'gravenward verify --help')";

    private readonly TempFolder _temp = new();
    private readonly string _folder;

    public VerifyUsageTests()
    {
        _folder = AuditFolderIn(_temp.Root);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    private static TestChain ThreeFiles()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        return chain;
    }

    // Each case: arguments after "verify", where {folder} is an audit folder, then the problem the one stderr line names.
    public static TheoryData<string, string> UsageErrors => new()
    {
        { "", "a log file or audit folder to check is required" },
        { "--json", "a log file or audit folder to check is required" },
        { "{folder} {folder}", "only one log file or audit folder may be given" },
        { "{folder} --bogus", "unknown option '--bogus'" },
        { "{folder} -x", "unknown option '-x'" },
        { "{folder} --anchors", "--anchors needs a value" },
        { "{folder} --anchors --json", "--anchors needs a value" },
        { "{folder} --anchors a.jsonl --anchors b.jsonl", "--anchors may be given only once" },
        { "{folder} --json --json", "--json may be given only once" },
        { "{folder} --all-instances --all-instances", "--all-instances may be given only once" },
    };

    [Theory]
    [MemberData(nameof(UsageErrors))]
    public void UsageErrorExits2(string arguments, string problem)
    {
        new TestChain().Start().WriteTo(_folder);
        string[] args = [.. arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(word => word == "{folder}" ? _folder : word)];

        var result = RunVerify(args);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal($"gravenward: {problem}{_helpHint}{Environment.NewLine}", result.Stderr);

        // With --json anywhere, the error is on stdout as JSON too.
        if (args.Contains("--json"))
        {
            AssertJsonError(result, problem);
        }
        else
        {
            Assert.Empty(result.Stdout);
        }
    }

    // VER-4: --json gives one JSON object on stdout for exit code 2 as well, beside the stderr line.
    [Fact]
    public void JsonOutputOnAUsageError()
    {
        new TestChain().Start().WriteTo(_folder);
        var missing = Path.Combine(_temp.Root, "nothing-here");

        var usage = RunVerify(_folder, "--bogus", "--json");
        var input = RunVerify(missing, "--json");
        var anchors = RunVerify(_folder, "--json", "--anchors", Path.Combine(_temp.Root, "none.jsonl"));

        Assert.Equal(2, usage.ExitCode);
        Assert.Equal($"gravenward: unknown option '--bogus'{_helpHint}{Environment.NewLine}", usage.Stderr);
        AssertJsonError(usage, "unknown option '--bogus'");
        Assert.Equal(2, input.ExitCode);
        Assert.Equal($"gravenward: {missing} does not exist{Environment.NewLine}", input.Stderr);
        AssertJsonError(input, $"{missing} does not exist");
        Assert.Equal(2, anchors.ExitCode);
        using var document = JsonDocument.Parse(anchors.Stdout);
        Assert.Equal("error", document.RootElement.GetProperty("result").GetString());
        Assert.StartsWith("cannot read the anchors file ", document.RootElement.GetProperty("error").GetString(), StringComparison.Ordinal);
    }

    private static void AssertJsonError(CliResult result, string problem)
    {
        Assert.Single(result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        var expected = new JsonObject { ["result"] = "error", ["error"] = problem };
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(result.Stdout)), result.Stdout);
    }

    [Fact]
    public void EmptyPathIsAUsageError()
    {
        var result = RunVerify(string.Empty);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal($"gravenward: the log file or audit folder must not be empty{_helpHint}{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void HelpPrintsUsageUnlessAProblemComesBeforeIt()
    {
        var result = RunVerify(_folder, "--bogus-is-not-read-after", "--help");

        Assert.Equal(2, result.ExitCode);

        var help = RunVerify("--help", "--bogus");

        Assert.Equal(0, help.ExitCode);
        Assert.Equal(VerifyCommand.Usage + Environment.NewLine, help.Stdout);
        Assert.Empty(help.Stderr);
    }

    [Fact]
    public void PathThatDoesNotExistExits2()
    {
        var missing = Path.Combine(_temp.Root, "nothing-here");

        var result = RunVerify(missing);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal($"gravenward: {missing} does not exist{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void FolderWithNoLogFilesAndNoInstanceIdExits2()
    {
        File.WriteAllText(Path.Combine(_folder, "audit-1.jsonl"), "{}\n");

        var result = RunVerify(_folder);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal(
            $"gravenward: {_folder} holds no audit log files (audit-NNNNNN.jsonl) and no readable instance_id file{Environment.NewLine}",
            result.Stderr);
    }

    // Section 7.5: a first start stopped after it wrote instance_id and before the first log file.
    [Fact]
    public void InstanceIdWithoutLogFilesIsAnEmptyChain()
    {
        File.WriteAllText(Path.Combine(_folder, "instance_id"), TestChain.InstanceId + "\n");

        var result = RunVerify(_folder);
        var json = VerifyAsJson(_folder);

        Assert.Equal(0, result.ExitCode);
        string[] expected =
        [
            $"checked: 0 files, 0 entries, instance {TestChain.InstanceId}",
            "note: no log files yet: the folder's instance_id names a chain with no entries yet (section 7.5)",
            "result: ok",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal(0, json.ExitCode);
        var expectedJson = JsonNode.Parse($$$"""
            {"result":"ok","warnings":[],"warning_count":0,"note":"no log files yet",
             "checked":{"files":0,"entries":0,"instance_id":"{{{TestChain.InstanceId}}}"}}
            """);
        Assert.True(JsonNode.DeepEquals(expectedJson, JsonNode.Parse(json.Text)), json.Text);
    }

    // VER-1: one file on its own. A later file begins with file_rotated, whose prev_hash is its old_last_hash.
    [Theory]
    [InlineData("audit-000001.jsonl", 0L, 4L)]
    [InlineData("audit-000002.jsonl", 5L, 8L)]
    [InlineData("audit-000003.jsonl", 9L, 11L)]
    public void SingleFileIsCheckedOnItsOwn(string name, long firstSeq, long lastSeq)
    {
        ThreeFiles().WriteTo(_folder);

        var json = VerifyAsJson(Path.Combine(_folder, name));

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(1, json.Checked.GetProperty("files").GetInt32());
        Assert.Equal(firstSeq, json.Checked.GetProperty("first_seq").GetInt64());
        Assert.Equal(lastSeq, json.Checked.GetProperty("last_seq").GetInt64());
    }

    [Fact]
    public void SingleFileUnderAnotherNameIsChecked()
    {
        var chain = ThreeFiles();
        chain.WriteTo(_folder);
        var copy = Path.Combine(_temp.Root, "copy.jsonl");
        File.Copy(chain.FileNamed("audit-000002.jsonl").PathIn(_folder), copy);

        var json = VerifyAsJson(copy);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(4, json.Checked.GetProperty("entries").GetInt64());
    }

    [Fact]
    public void SingleFileWithAProblemExits1()
    {
        var chain = ThreeFiles();
        chain.FileNamed("audit-000002.jsonl").Lines.RemoveAt(2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(LogPath(_folder, 2));

        json.AssertProblem("missing_entry", "audit-000002.jsonl", 3, 8);
    }

    // Section 3.2: older files removed for retention; the chain starts at the lowest file left.
    [Fact]
    public void FolderWhoseLowestFileIsNotTheFirstVerifies()
    {
        ThreeFiles().WriteTo(_folder);
        File.Delete(LogPath(_folder, 1));
        File.WriteAllText(Path.Combine(_folder, "audit-000001.jsonl.partial"), "{");

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(5, json.Checked.GetProperty("first_seq").GetInt64());
        Assert.Equal(11, json.Checked.GetProperty("last_seq").GetInt64());
        Assert.Equal(7, json.Checked.GetProperty("entries").GetInt64());

        // The .partial copy belongs to a removed file, so whether it was recorded cannot be told.
        Assert.Empty(json.Warnings);
    }

    [Fact]
    public void JsonOutputForAnOkChain()
    {
        ThreeFiles().WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        var expected = JsonNode.Parse($$$"""
            {"result":"ok","warnings":[],"warning_count":0,
             "checked":{"files":3,"entries":12,"first_seq":0,"last_seq":11,"instance_id":"{{{TestChain.InstanceId}}}"}}
            """);
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(json.Text)), json.Text);
        Assert.Single(json.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void JsonOutputForAProblemAndAnchors()
    {
        var chain = ThreeFiles();
        chain.FileNamed("audit-000002.jsonl").Lines.RemoveAt(2);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId, 3, chain.Entries[3].Hash), (TestChain.InstanceId, 10, chain.Entries[10].Hash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        var expected = JsonNode.Parse($$$"""
            {"result":"problem",
             "problem":{"type":"missing_entry","file":"audit-000002.jsonl","line":3,"seq":8,"detail":"seq 7 is missing (AUD-4)"},
             "warnings":[],"warning_count":0,
             "anchors":{"matched":1,"hash_differs":0,"missing_from_chain":0,"outside_retained_log":0,"outside_checked_file":0,"not_checked":1,
                        "other_instance":0,"log_missing":0,"problems":[],"problem_count":0,"other_instances":[],
                        "other_instance_count":0,"all_instances":false},
             "checked":{"files":2,"entries":7,"first_seq":0,"last_seq":6,"instance_id":"{{{TestChain.InstanceId}}}"}}
            """);
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(json.Text)), json.Text);
    }

    // VER-5: nothing is written, created or removed in the folder, whatever it holds.
    [Fact]
    public void FilesAreUnchanged()
    {
        var chain = ThreeFiles();
        chain.FileNamed("audit-000002.jsonl").Lines.RemoveAt(1);
        chain.WriteTo(_folder);
        File.AppendAllText(LogPath(_folder, 3), "{\"partly");
        File.WriteAllText(Path.Combine(_folder, "audit-000003.jsonl.partial"), "{");
        File.WriteAllText(Path.Combine(_folder, AuditFolder.LockFileName), string.Empty);
        File.WriteAllText(
            Path.Combine(_folder, AuditFolder.OwnerFileName),
            "gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000042\n");
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId, 2, chain.Entries[2].Hash));
        var before = Snapshot(_temp.Root);

        Assert.Equal(1, RunVerify(_folder, "--anchors", anchors).ExitCode);
        Assert.Equal(0, RunVerify(LogPath(_folder, 1), "--anchors", anchors, "--json").ExitCode);
        Assert.Equal(1, RunVerify(LogPath(_folder, 2)).ExitCode);
        Assert.Equal(0, RunVerify(LogPath(_folder, 3)).ExitCode);

        Assert.Equal(before, Snapshot(_temp.Root));
    }

    // VER-5: works beside a running gateway, which holds the lock, keeps the owner record (section 7.5) and has the
    // newest file open for appending.
    [Fact]
    public void WorksWhileAWriterHoldsTheLockAndTheLog()
    {
        ThreeFiles().WriteTo(_folder);
        using var held = new FileStream(Path.Combine(_folder, AuditFolder.LockFileName), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        File.WriteAllText(
            Path.Combine(_folder, AuditFolder.OwnerFileName),
            "gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000007\n");
        using var appending = new FileStream(LogPath(_folder, 3), FileMode.Append, FileAccess.Write, FileShare.Read);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(12, json.Checked.GetProperty("entries").GetInt64());
    }

    // The real writer (T11, T12): rotation, restarts, entries that span the reader's buffer, and an anchor on the last
    // synced entry (ANC-6).
    [Fact]
    public async Task ChainWrittenByTheWriterVerifies()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        AuditSyncPoint? synced = null;
        for (var run = 0; run < 2; run++)
        {
            var writer = new AuditWriter(new AuditWriterOptions
            {
                Folder = _folder,
                GatewayStart = new AuditGatewayStart("1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", TestChain.PolicyHash, allowHttpIssuers: false),
                RotateMegabytes = 1,
            });
            await using (writer)
            {
                writer.Start();
                var state = await writer.Started.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken);
                Assert.True(state.IsReady, state.Reason);
                for (var i = 0; i < 4; i++)
                {
                    var big = new JsonObject { ["type"] = "decision", ["path"] = "/" + new string('p', 300_000), ["n"] = i };
                    Assert.True((await writer.AppendAsync(big, cancellationToken)).IsWritten);
                }

                Assert.True((await writer.AppendLastAsync(new JsonObject { ["type"] = "gateway_stop" }, cancellationToken)).IsWritten);
            }

            synced = writer.LastSynced;
        }

        Assert.NotNull(synced);
        var anchors = WriteAnchors(_temp.Root, (synced.InstanceId, synced.Seq, synced.Hash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
        Assert.True(json.Checked.GetProperty("files").GetInt32() >= 3, json.Text);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(synced.Seq, json.Checked.GetProperty("last_seq").GetInt64());
    }

    private static string Snapshot(string root)
    {
        var lines = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Order(StringComparer.Ordinal)
            .Select(path => $"{Path.GetRelativePath(root, path)} {Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}");
        return string.Join("\n", lines);
    }
}
