using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14: VER-1 and VER-2. Each problem type with its file, line and seq; the first problem stops the check. The chains
// are written line by line as the writer writes them (TestChain), then changed as TST-5 does.
public sealed class VerifyChainTests : IDisposable
{
    private const string _first = "audit-000001.jsonl";
    private const string _second = "audit-000002.jsonl";
    private const string _third = "audit-000003.jsonl";

    private readonly TempFolder _temp = new();
    private readonly string _folder;

    public VerifyChainTests()
    {
        _folder = AuditFolderIn(_temp.Root);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    // seq 0 to 6 in one file: line n holds seq n - 1.
    private static TestChain OneFile() => new TestChain().Start().Decisions(5);

    // seq 0 to 4 in the first file, 5 to 8 in the second (file_rotated at 5), 9 to 11 in the third (file_rotated at 9).
    private static TestChain ThreeFiles()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        return chain;
    }

    [Fact]
    public void FolderOfRotatedFilesIsOk()
    {
        ThreeFiles().WriteTo(_folder);

        var result = RunVerify(_folder);

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Stderr);
        Assert.Equal(
            $"checked: 3 files, 12 entries, seq 0 to 11, instance {TestChain.InstanceId}{Environment.NewLine}result: ok{Environment.NewLine}",
            result.Stdout);
    }

    [Fact]
    public void ChangedFieldIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[3] = lines[3].Replace("\"decision\":\"deny\"", "\"decision\":\"allow\"", StringComparison.Ordinal);
        chain.WriteTo(_folder);

        var result = RunVerify(_folder);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(
            $"problem: changed_entry: {_first} line 4 seq 3: its hash does not match the entry (AUD-3)",
            result.Stdout.Split(Environment.NewLine)[0]);
        Assert.EndsWith($"result: problem{Environment.NewLine}", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void RespacedLineIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[3] = lines[3].Replace(",", ", ", StringComparison.Ordinal);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("changed_entry", _first, 4, 3);
    }

    [Fact]
    public void CrlfLineEndIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[2] += "\r";
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("changed_entry", _first, 3, 2);
    }

    [Fact]
    public void DeletedLineIsAMissingEntry()
    {
        var chain = OneFile();
        chain.FileNamed(_first).Lines.RemoveAt(3);
        chain.WriteTo(_folder);

        var result = RunVerify(_folder);

        Assert.Equal(1, result.ExitCode);
        string[] expected =
        [
            $"problem: missing_entry: {_first} line 4 seq 4: seq 3 is missing (AUD-4)",
            $"checked: 1 file, 3 entries, seq 0 to 2, instance {TestChain.InstanceId}",
            "result: problem",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void SeveralDeletedLinesAreOneMissingEntry()
    {
        var chain = OneFile();
        chain.FileNamed(_first).Lines.RemoveRange(2, 3);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("missing_entry", _first, 3, 5);
        Assert.Equal("seq 2 to 4 are missing (AUD-4)", json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void SwappedLinesAreAReorderedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        (lines[3], lines[4]) = (lines[4], lines[3]);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("reordered_entry", _first, 4, 4);
        Assert.Equal($"seq 4 comes before seq 3, which is at {_first} line 5 (AUD-4)", json.Problem.GetProperty("detail").GetString());
    }

    // The first entry of a chain is looked at as any other: seq 0 comes later, so the lines were reordered, not lost.
    [Fact]
    public void SwappedFirstTwoLinesAreAReorderedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        (lines[0], lines[1]) = (lines[1], lines[0]);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("reordered_entry", _first, 1, 1);
        Assert.Equal($"seq 1 comes before seq 0, which is at {_first} line 2 (AUD-4)", json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void RepeatedLineIsAReorderedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines.Insert(4, lines[3]);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("reordered_entry", _first, 5, 3);
        Assert.Equal("seq 3 repeats that of the entry before it (AUD-4)", json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void LineMovedBackIsAReorderedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        var moved = lines[1];
        lines.RemoveAt(1);
        lines.Insert(4, moved);
        chain.WriteTo(_folder);

        // seq 0, 2, 3, 4, 1: the first break is the jump from 0 to 2, and seq 1 comes later.
        var json = VerifyAsJson(_folder);

        json.AssertProblem("reordered_entry", _first, 2, 2);
    }

    [Theory]
    [InlineData("{\"seq\":3,")]
    [InlineData("")]
    [InlineData("[1,2,3]")]
    [InlineData("{\"seq\":3,\"seq\":3}")]
    public void LineThatIsNotAllowedInputIsBadJson(string line)
    {
        var chain = OneFile();
        chain.FileNamed(_first).Lines[3] = line;
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("bad_json", _first, 4, null);
    }

    [Fact]
    public void LineLongerThanTheWriterLimitIsBadJson()
    {
        var chain = OneFile();
        chain.FileNamed(_first).Lines[2] = new string('x', AuditWriter.MaxLineBytes + 1);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("bad_json", _first, 3, null);
        Assert.Equal(
            "the line is 1048577 bytes long, more than the 1048576 bytes an entry can take",
            json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void EntryWithoutACommonFieldIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[3] = TestChain.Rewrite(lines[3], entry => entry.Remove("ts"));
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("changed_entry", _first, 4, 3);
        Assert.Equal("the entry has no valid ts, which every entry has (section 7.2)", json.Problem.GetProperty("detail").GetString());
    }

    // The rewritten entry passes its own checks, but the next entry's prev_hash still names its old hash, so the
    // rewritten one is reported.
    [Fact]
    public void RewrittenEntryWithItsHashRecomputedIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[3] = TestChain.Rewrite(lines[3], entry => entry["decision"] = "allow");
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("changed_entry", _first, 4, 3);
        Assert.Equal(
            "its hash is not the prev_hash of the entry after it, at line 5 (AUD-3)",
            json.Problem.GetProperty("detail").GetString());
    }

    // As within a file: the next file's file_rotated still names the old hash of the rewritten entry.
    [Fact]
    public void RehashedLastEntryOfAFileIsAChangedEntry()
    {
        var chain = ThreeFiles();
        var lines = chain.FileNamed(_first).Lines;
        lines[4] = TestChain.Rewrite(lines[4], entry => entry["decision"] = "allow");
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("changed_entry", _first, 5, 4);
        Assert.Equal(
            $"its hash is not the old_last_hash of the file_rotated entry after it, at {_second} line 1 (AUD-3, AUD-7)",
            json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void EntryOfAnotherInstanceIsAChangedEntry()
    {
        var chain = OneFile();
        var lines = chain.FileNamed(_first).Lines;
        lines[3] = TestChain.Rewrite(lines[3], entry => entry["instance_id"] = TestChain.OtherInstanceId);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("changed_entry", _first, 4, 3);
    }

    [Fact]
    public void FirstFileThatDoesNotStartAtSeqZeroIsAMissingEntry()
    {
        var chain = OneFile();
        chain.FileNamed(_first).Lines.RemoveRange(0, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("missing_entry", _first, 1, 2);
        Assert.StartsWith("seq 0 to 1 are missing", json.Problem.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void SeqZeroThatIsNotChainStartIsAChangedEntry()
    {
        var chain = new TestChain();
        chain.Add("gateway_start");
        chain.Decisions(2);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("changed_entry", _first, 1, 0);
    }

    [Fact]
    public void MissingFileNumberIsABreakBetweenFiles()
    {
        ThreeFiles().WriteTo(_folder);
        File.Delete(Path.Combine(_folder, _second));

        var json = VerifyAsJson(_folder);

        json.AssertProblem("break_between_files", _third, 1, null);
        Assert.Equal($"{_second} is missing (AUD-7)", json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void LastEntryOfAFileDeletedIsABreakBetweenFiles()
    {
        var chain = ThreeFiles();
        chain.FileNamed(_first).Lines.RemoveAt(4);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("break_between_files", _second, 1, 5);
        Assert.Equal(
            $"its file_rotated entry is at seq 5, but {_first} ends at seq 3 (AUD-4, AUD-7)",
            json.Problem.GetProperty("detail").GetString());
    }

    // TST-5 "replaces a file": a file with its own valid chain in place of the real one. One whose seq numbers happen to
    // follow on cannot be told from a rewritten last entry of the file before (RehashedLastEntryOfAFileIsAChangedEntry).
    [Fact]
    public void ReplacedFileIsABreakBetweenFiles()
    {
        var chain = ThreeFiles();
        var other = new TestChain().Start();
        other.Decision("allow");
        other.Decisions(3);
        other.Rotate();
        other.Decisions(3);
        var replaced = chain.FileNamed(_second).Lines;
        replaced.Clear();
        replaced.AddRange(other.FileNamed(_second).Lines);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("break_between_files", _second, 1, 6);
        Assert.Equal(
            $"its file_rotated entry is at seq 6, but {_first} ends at seq 4 (AUD-4, AUD-7)",
            json.Problem.GetProperty("detail").GetString());
    }

    // A log put in place of the folder's own, from another instance, is a valid chain on its own; the folder's
    // instance_id file shows it.
    [Fact]
    public void FolderInstanceIdThatDiffersFromTheEntriesIsABreakBetweenFiles()
    {
        new TestChain(TestChain.OtherInstanceId).Start().Decisions(3).WriteTo(_folder, withInstanceId: false);
        File.WriteAllText(Path.Combine(_folder, AuditFolder.InstanceIdFileName), TestChain.InstanceId + "\n");

        var json = VerifyAsJson(_folder);

        json.AssertProblem("break_between_files", _first, 1, 0);
        Assert.Equal("its instance_id differs from the folder's instance_id file (AUD-6)", json.Problem.GetProperty("detail").GetString());
        Assert.Equal(TestChain.InstanceId, json.Checked.GetProperty("instance_id").GetString());
        Assert.Equal(0, json.Checked.GetProperty("entries").GetInt64());
    }

    [Fact]
    public void FileOfAnotherInstanceIsABreakBetweenFiles()
    {
        var chain = ThreeFiles();
        var other = new TestChain(TestChain.OtherInstanceId).Start().Decisions(3);
        other.Rotate();
        other.Decisions(3);
        var replaced = chain.FileNamed(_second).Lines;
        replaced.Clear();
        replaced.AddRange(other.FileNamed(_second).Lines);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("break_between_files", _second, 1, 5);
    }

    [Fact]
    public void LaterFileThatDoesNotBeginWithFileRotatedIsABreakBetweenFiles()
    {
        var chain = ThreeFiles();
        chain.FileNamed(_second).Lines.RemoveAt(0);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("break_between_files", _second, 1, 6);
        Assert.Equal(
            $"{_second} does not begin with file_rotated, as every log file after the first does (AUD-7)",
            json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void FileRotatedNamingAnotherFileIsABreakBetweenFiles()
    {
        var chain = ThreeFiles();
        var lines = chain.FileNamed(_third).Lines;
        lines[0] = TestChain.Rewrite(lines[0], entry => entry["old_file"] = _first);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("break_between_files", _third, 1, 9);
    }

    [Fact]
    public void EmptyFileBeforeTheLastIsABreakBetweenFiles()
    {
        ThreeFiles().WriteTo(_folder);
        File.WriteAllBytes(Path.Combine(_folder, _second), []);

        VerifyAsJson(_folder).AssertProblem("break_between_files", _second, null, null);
    }

    // A rotation cut short leaves the highest file empty (section 7.6); the gateway finishes it when it starts.
    [Fact]
    public void EmptyHighestFileIsOk()
    {
        ThreeFiles().WriteTo(_folder);
        File.WriteAllBytes(LogPath(_folder, 4), []);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(4, json.Checked.GetProperty("files").GetInt32());
        Assert.Empty(json.Warnings);
    }

    // TST-5 "cuts off the end": without anchors nothing shows it (VER-3 covers it).
    [Fact]
    public void CutOffEndWithoutAnchorsIsOk()
    {
        var chain = ThreeFiles();
        chain.FileNamed(_third).Lines.RemoveRange(1, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(9, json.Checked.GetProperty("last_seq").GetInt64());
    }

    // VER-2: the first problem stops the check, so a later one is not reported.
    [Fact]
    public void OnlyTheFirstProblemIsReported()
    {
        var chain = ThreeFiles();
        chain.FileNamed(_first).Lines.RemoveAt(2);
        chain.FileNamed(_third).Lines[1] = "not json";
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("missing_entry", _first, 3, 3);
        Assert.Equal(1, json.Checked.GetProperty("files").GetInt32());
        Assert.Equal(2, json.Checked.GetProperty("entries").GetInt64());
    }

    [Fact]
    public void AllowWithoutCompletionAndCompletionWithoutDecisionAreNotProblems()
    {
        // T13: the caller of an allow may have had 503 audit_unavailable, and a stop can leave a completion whose
        // decision was never written.
        var chain = new TestChain().Start();
        chain.Decision("allow");
        chain.Add("completion", new JsonObject { ["request_id"] = "req-elsewhere", ["reason"] = "shutdown_aborted", ["duration_ms"] = 5 });
        chain.Decision("allow");
        chain.Add("gateway_stop");
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
    }
}
