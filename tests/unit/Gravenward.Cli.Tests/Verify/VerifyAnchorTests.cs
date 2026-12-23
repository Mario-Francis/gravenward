using System.Text;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14: VER-3. The chain compared with anchors from an export file (ANC-2).
public sealed class VerifyAnchorTests : IDisposable
{
    private const string _first = "audit-000001.jsonl";
    private const string _wrongHash = "0000000000000000000000000000000000000000000000000000000000000001";

    private readonly TempFolder _temp = new();
    private readonly string _folder;

    public VerifyAnchorTests()
    {
        _folder = AuditFolderIn(_temp.Root);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    private static (string, long, string) AnchorOn(TestEntry entry) => (TestChain.InstanceId, entry.Seq, entry.Hash);

    [Fact]
    public void MatchingAnchorsAreCounted()
    {
        var chain = new TestChain().Start().Decisions(5);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[2]), AnchorOn(chain.Entries[6]));

        var result = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(0, result.ExitCode);
        string[] expected =
        [
            $"checked: 1 file, 7 entries, seq 0 to 6, instance {TestChain.InstanceId}",
            "anchors: 2 matched, 0 hash_differs, 0 missing_from_chain, 0 outside_retained_log, 0 outside_checked_file, 0 not_checked, 0 other_instance_not_checked, 0 log_missing",
            "result: ok",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void AnchorWhoseHashDiffersIsAProblem()
    {
        var chain = new TestChain().Start().Decisions(5);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[2]), (TestChain.InstanceId, 4, _wrongHash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.Equal("problem", json.Result);
        Assert.False(json.HasProblem);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(1, json.AnchorCount("hash_differs"));
        var problem = Assert.Single(json.Anchors.GetProperty("problems").EnumerateArray());
        Assert.Equal("hash_differs", problem.GetProperty("type").GetString());
        Assert.Equal(4, problem.GetProperty("seq").GetInt64());
        Assert.Equal(2, problem.GetProperty("line").GetInt64());
    }

    // VER-3: "Delete the last 100 entries after an anchor: truncation reported."
    [Fact]
    public void DeletingTheLast100EntriesAfterAnAnchorIsMissingFromChain()
    {
        var chain = new TestChain().Start().Decisions(248);
        var lines = chain.FileNamed(_first).Lines;
        Assert.Equal(250, lines.Count);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[100]), AnchorOn(chain.Entries[200]));
        lines.RemoveRange(150, 100);
        chain.WriteTo(_folder);

        var result = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(1, result.ExitCode);
        string[] expected =
        [
            $"checked: 1 file, 150 entries, seq 0 to 149, instance {TestChain.InstanceId}",
            "anchors: 1 matched, 0 hash_differs, 1 missing_from_chain, 0 outside_retained_log, 0 outside_checked_file, 0 not_checked, 0 other_instance_not_checked, 0 log_missing",
            $"anchor problem: missing_from_chain: anchors line 2: instance {TestChain.InstanceId} seq 200",
            "result: problem",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    // VER-3: "Remove the oldest file: its anchors are reported as outside the retained log, and the rest verifies."
    [Fact]
    public void RemovingTheOldestFileLeavesItsAnchorsOutsideTheRetainedLog()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        chain.WriteTo(_folder);
        File.Delete(LogPath(_folder, 1));
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[1]), AnchorOn(chain.Entries[4]), AnchorOn(chain.Entries[7]), AnchorOn(chain.Entries[11]));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        Assert.Equal(2, json.AnchorCount("outside_retained_log"));
        Assert.Equal(2, json.AnchorCount("matched"));
        Assert.Equal(0, json.AnchorCount("missing_from_chain"));
        Assert.Equal(5, json.Checked.GetProperty("first_seq").GetInt64());
        Assert.Equal(2, json.Checked.GetProperty("files").GetInt32());
    }

    [Fact]
    public void AnchorsForAnotherInstanceAreListedAndNotCompared()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(
            _temp.Root,
            AnchorOn(chain.Entries[3]),
            (TestChain.OtherInstanceId, 3, _wrongHash),
            (TestChain.OtherInstanceId, 900, _wrongHash));

        var result = RunVerify(_folder, "--anchors", anchors);
        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains(", 2 other_instance_not_checked, 0 log_missing" + Environment.NewLine, result.Stdout, StringComparison.Ordinal);
        Assert.Contains(
            $"note: other instance, not checked: {TestChain.OtherInstanceId} (2 anchors){Environment.NewLine}",
            result.Stdout,
            StringComparison.Ordinal);
        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(2, json.AnchorCount("other_instance"));
        Assert.Equal(0, json.AnchorCount("log_missing"));
        var other = Assert.Single(json.Anchors.GetProperty("other_instances").EnumerateArray());
        Assert.Equal(TestChain.OtherInstanceId, other.GetProperty("instance_id").GetString());
        Assert.Equal(2, other.GetProperty("anchors").GetInt32());
    }

    // Section 7.8: two anchors for one seq with different hashes cannot both be right; the one the entry matches still
    // counts as matched.
    [Fact]
    public void TwoAnchorsForOneSeqWithDifferentHashesAreAHashDiffers()
    {
        var chain = new TestChain().Start().Decisions(5);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[4]), (TestChain.InstanceId, 4, _wrongHash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);
        var text = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.False(json.HasProblem);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(1, json.AnchorCount("hash_differs"));
        var problem = Assert.Single(json.Anchors.GetProperty("problems").EnumerateArray());
        Assert.Equal("hash_differs", problem.GetProperty("type").GetString());
        Assert.Equal(4, problem.GetProperty("seq").GetInt64());
        Assert.Equal(2, problem.GetProperty("line").GetInt64());
        Assert.Equal("anchors line 1 has another hash for this seq", problem.GetProperty("detail").GetString());
        Assert.Contains(
            $"anchor problem: hash_differs: anchors line 2: instance {TestChain.InstanceId} seq 4: anchors line 1 has another hash for this seq{Environment.NewLine}",
            text.Stdout,
            StringComparison.Ordinal);
    }

    // Neither anchor can be compared with an entry, below the retained log or above its end, but they contradict each
    // other.
    [Theory]
    [InlineData(1L)]
    [InlineData(40L)]
    public void TwoAnchorsForOneSeqThatTheChainDoesNotHoldAreAHashDiffers(long seq)
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(3);
        chain.WriteTo(_folder);
        File.Delete(LogPath(_folder, 1));
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId, seq, chain.Entries[1].Hash), (TestChain.InstanceId, seq, _wrongHash), AnchorOn(chain.Entries[6]));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.False(json.HasProblem);
        Assert.Equal(2, json.AnchorCount("hash_differs"));
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(0, json.AnchorCount("outside_retained_log"));
        Assert.Equal(0, json.AnchorCount("missing_from_chain"));
        var problems = json.Anchors.GetProperty("problems").EnumerateArray().ToArray();
        long[] lines = [1, 2];
        Assert.Equal(lines, problems.Select(problem => problem.GetProperty("line").GetInt64()).ToArray());
        Assert.All(problems, problem => Assert.Equal("hash_differs", problem.GetProperty("type").GetString()));
        Assert.Equal("anchors line 2 has another hash for this seq", problems[0].GetProperty("detail").GetString());
        Assert.Equal("anchors line 1 has another hash for this seq", problems[1].GetProperty("detail").GetString());
    }

    [Fact]
    public void AnchorsAboveAChainProblemAreNotChecked()
    {
        var chain = new TestChain().Start().Decisions(5);
        chain.FileNamed(_first).Lines[3] = "not json";
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[1]), AnchorOn(chain.Entries[5]), AnchorOn(chain.Entries[6]));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        json.AssertProblem("bad_json", _first, 4, null);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(2, json.AnchorCount("not_checked"));
        Assert.Equal(0, json.AnchorCount("missing_from_chain"));
    }

    // Section 7.5: a log emptied after it held entries is caught by its anchors.
    [Fact]
    public void EmptiedLogWithAnchorsIsMissingFromChain()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.WriteTo(_folder);
        File.WriteAllBytes(LogPath(_folder, 1), []);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[3]));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.False(json.HasProblem);
        Assert.Equal(1, json.AnchorCount("missing_from_chain"));
        Assert.Equal(TestChain.InstanceId, json.Checked.GetProperty("instance_id").GetString());
    }

    // Section 7.5: a folder whose log files were deleted, leaving instance_id, is an empty chain; its anchors show the loss.
    [Fact]
    public void DeletedLogsWithAnchorsAreMissingFromChain()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Rotate();
        chain.WriteTo(_folder);
        File.Delete(LogPath(_folder, 1));
        File.Delete(LogPath(_folder, 2));
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[2]), AnchorOn(chain.Entries[4]));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.False(json.HasProblem);
        Assert.Equal(2, json.AnchorCount("missing_from_chain"));
        Assert.Equal(0, json.Checked.GetProperty("files").GetInt32());
        Assert.Equal(TestChain.InstanceId, json.Checked.GetProperty("instance_id").GetString());
    }

    // With no instance_id file and no entry, the anchors cannot be compared with any chain.
    [Fact]
    public void EmptiedLogWithoutAnInstanceIdFileAndWithAnchorsExits2()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.WriteTo(_folder, withInstanceId: false);
        File.WriteAllBytes(LogPath(_folder, 1), []);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[3]));

        var result = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal(
            $"gravenward: cannot compare the anchors: {_folder} has no readable instance_id file and its log files hold no entries{Environment.NewLine}",
            result.Stderr);
        Assert.Equal(0, RunVerify(_folder).ExitCode);
    }

    // The log files replaced by another instance's valid chain: none of the folder instance's anchored entries is there.
    [Fact]
    public void LogReplacedByAnotherInstanceWithAnchorsIsAProblem()
    {
        var chain = new TestChain().Start().Decisions(3);
        var other = new TestChain(TestChain.OtherInstanceId).Start().Decisions(5);
        other.WriteTo(_folder, withInstanceId: false);
        File.WriteAllText(Path.Combine(_folder, "instance_id"), TestChain.InstanceId + "\n");
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[1]), AnchorOn(chain.Entries[4]), (TestChain.OtherInstanceId, 6, other.Entries[6].Hash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        json.AssertProblem("break_between_files", _first, 1, 0);
        Assert.Equal(2, json.AnchorCount("missing_from_chain"));
        Assert.Equal(0, json.AnchorCount("not_checked"));
        Assert.Equal(1, json.AnchorCount("other_instance"));
        Assert.Equal(TestChain.InstanceId, json.Checked.GetProperty("instance_id").GetString());
    }

    // A file checked on its own is only part of its chain: anchors on the other files are not missing from it.
    [Fact]
    public void SingleFileWithAnchorsPastItsEndIsNotAProblem()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, AnchorOn(chain.Entries[1]), AnchorOn(chain.Entries[6]), AnchorOn(chain.Entries[10]));

        var json = VerifyAsJson(LogPath(_folder, 2), "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(2, json.AnchorCount("outside_checked_file"));
        Assert.Equal(0, json.AnchorCount("outside_retained_log"));
        Assert.Equal(0, json.AnchorCount("missing_from_chain"));
    }

    // An export may change the case of a UUID; the gateway writes it in lowercase.
    [Fact]
    public void UppercaseAnchorInstanceIdMatches()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.WriteTo(_folder);
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId.ToUpperInvariant(), 3, chain.Entries[3].Hash));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(1, json.AnchorCount("matched"));
        Assert.Equal(0, json.AnchorCount("other_instance"));
    }

    [Fact]
    public void RepeatedAnchorCountsOnceAndExportFormsAreRead()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.WriteTo(_folder);
        var hash = chain.Entries[3].Hash;
        var anchors = Path.Combine(_temp.Root, "anchors.jsonl");
        File.WriteAllText(anchors, string.Concat(
            "\uFEFF",
            $"{{\"instance_id\":\"{TestChain.InstanceId}\",\"seq\":3,\"hash\":\"{hash}\"}}\r\n",
            "\r\n",
            $"{{\"instance_id\":\"{TestChain.InstanceId}\",\"seq\":3,\"hash\":\"{hash}\",\"extra\":[1]}}\n",
            $"{{\"hash\":\"{hash.ToUpperInvariant()}\",\"seq\":\"3\",\"instance_id\":\"{TestChain.InstanceId}\"}}"));

        var json = VerifyAsJson(_folder, "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(1, json.AnchorCount("matched"));
    }

    // Each case: the second line of the anchors file, and what the error says of it.
    public static TheoryData<string, string> BadAnchorLines => new()
    {
        { "not json", "is not JSON" },
        { "[1]", "is not a JSON object" },
        { "{\"seq\":1,\"hash\":\"" + _wrongHash + "\"}", "has no instance_id string" },
        { "{\"instance_id\":\"\",\"seq\":1,\"hash\":\"" + _wrongHash + "\"}", "has no instance_id string" },
        { "{\"instance_id\":\"x\",\"hash\":\"" + _wrongHash + "\"}", "has no seq that is a whole number of at least 0" },
        { "{\"instance_id\":\"x\",\"seq\":-1,\"hash\":\"" + _wrongHash + "\"}", "has no seq that is a whole number of at least 0" },
        { "{\"instance_id\":\"x\",\"seq\":1.5,\"hash\":\"" + _wrongHash + "\"}", "has no seq that is a whole number of at least 0" },
        { "{\"instance_id\":\"x\",\"seq\":\"1a\",\"hash\":\"" + _wrongHash + "\"}", "has no seq that is a whole number of at least 0" },
        { "{\"instance_id\":\"x\",\"seq\":1}", "has no hash of 64 hex digits" },
        { "{\"instance_id\":\"x\",\"seq\":1,\"hash\":\"abc\"}", "has no hash of 64 hex digits" },
        { "{\"instance_id\":\"x\",\"seq\":1,\"hash\":\"" + new string('g', 64) + "\"}", "has no hash of 64 hex digits" },
    };

    [Theory]
    [MemberData(nameof(BadAnchorLines))]
    public void BadAnchorsLineExits2WithItsLineNumber(string line, string problem)
    {
        new TestChain().Start().WriteTo(_folder);
        var anchors = Path.Combine(_temp.Root, "anchors.jsonl");
        File.WriteAllText(anchors, $"{{\"instance_id\":\"x\",\"seq\":0,\"hash\":\"{_wrongHash}\"}}\n{line}\n");

        var result = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal($"gravenward: line 2 of the anchors file {problem}{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void AnchorsFileThatIsNotUtf8Exits2()
    {
        new TestChain().Start().WriteTo(_folder);
        var anchors = Path.Combine(_temp.Root, "anchors.jsonl");
        var valid = Encoding.UTF8.GetBytes($"{{\"instance_id\":\"x\",\"seq\":0,\"hash\":\"{_wrongHash}\"}}\n");
        File.WriteAllBytes(anchors, [.. valid, .. valid, (byte)'{', 0xFF, (byte)'}', (byte)'\n', .. valid]);

        var result = RunVerify(_folder, "--anchors", anchors);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal($"gravenward: line 3 of the anchors file is not valid UTF-8{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void MissingAnchorsFileExits2()
    {
        new TestChain().Start().WriteTo(_folder);

        var result = RunVerify(_folder, "--anchors", Path.Combine(_temp.Root, "none.jsonl"));

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.StartsWith("gravenward: cannot read the anchors file ", result.Stderr, StringComparison.Ordinal);
    }
}
