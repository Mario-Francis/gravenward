using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14: warnings, which leave the exit code at 0 (AUD-14, AUD-12), and the section 7.6 rule for a break after a recorded
// fsync failure.
public sealed class VerifyWarningTests : IDisposable
{
    private const string _first = "audit-000001.jsonl";
    private const string _second = "audit-000002.jsonl";

    private readonly TempFolder _temp = new();
    private readonly string _folder;

    public VerifyWarningTests()
    {
        _folder = AuditFolderIn(_temp.Root);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void TimestampGoingBackwardsIsAWarning()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Add("decision", new JsonObject { ["decision"] = "deny" }, ts: new DateTimeOffset(2026, 12, 20, 11, 0, 0, TimeSpan.Zero));
        chain.Decisions(2);
        chain.WriteTo(_folder);

        var result = RunVerify(_folder);

        Assert.Equal(0, result.ExitCode);
        string[] expected =
        [
            $"checked: 1 file, 7 entries, seq 0 to 6, instance {TestChain.InstanceId}",
            $"warning: ts_backwards: {_first} line 5 seq 4: ts is earlier than that of the entry before it, at seq 3; keep the host clock synced (AUD-14)",
            "result: ok",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void TimestampGoingBackwardsAcrossFilesIsAWarning()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Rotate(ts: new DateTimeOffset(2026, 12, 20, 11, 0, 0, TimeSpan.Zero));
        chain.Decisions(1);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        var warning = Assert.Single(json.Warnings);
        Assert.Equal("ts_backwards", warning.GetProperty("type").GetString());
        Assert.Equal(_second, warning.GetProperty("file").GetString());
        Assert.Equal(1, warning.GetProperty("line").GetInt64());
        Assert.Equal(4, warning.GetProperty("seq").GetInt64());
    }

    [Fact]
    public void PartlyWrittenLastLineIsAWarning()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.WriteTo(_folder);
        AppendBytes(LogPath(_folder, 1), "{\"caller\":{\"issuer\":"u8.ToArray());

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        var warning = Assert.Single(json.Warnings);
        Assert.Equal("partial_last_line", warning.GetProperty("type").GetString());
        Assert.Equal(_first, warning.GetProperty("file").GetString());
        Assert.Equal(5, warning.GetProperty("line").GetInt64());
        Assert.False(warning.TryGetProperty("seq", out _));
        Assert.StartsWith("20 bytes after the last LF", warning.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void PartlyWrittenLineBeforeALaterFileIsBadJson()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Rotate();
        chain.WriteTo(_folder);
        AppendBytes(LogPath(_folder, 1), "{\"seq\""u8.ToArray());

        VerifyAsJson(_folder).AssertProblem("bad_json", _first, 5, null);
    }

    // The writer never writes a line longer than its limit, so such bytes are not a line it was writing.
    [Fact]
    public void TooLongPartialLastLineIsBadJson()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.WriteTo(_folder);
        AppendBytes(LogPath(_folder, 1), [.. Enumerable.Repeat((byte)'x', AuditWriter.MaxLineBytes + 1)]);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("bad_json", _first, 5, null);
        Assert.Empty(json.Warnings);
        Assert.StartsWith("1048577 bytes after the last LF are more than the 1048576 bytes", json.Problem.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void PartialFileThatNoEntryRecordsIsAWarning()
    {
        new TestChain().Start().Decisions(2).WriteTo(_folder);
        File.WriteAllText(Path.Combine(_folder, "audit-000001.jsonl.partial"), "{\"seq\":");

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        var warning = Assert.Single(json.Warnings);
        Assert.Equal("unrecorded_partial", warning.GetProperty("type").GetString());
        Assert.Equal("audit-000001.jsonl.partial", warning.GetProperty("file").GetString());
        Assert.False(warning.TryGetProperty("line", out _));
    }

    [Fact]
    public void RecordedPartialFilesAreNotReported()
    {
        // A chain_recovered entry repeated after a failed recovery write is fine too.
        var chain = new TestChain().Start().Decisions(2);
        var recovered = new JsonObject { ["reason"] = "partial_line", ["partial_file"] = "audit-000001.jsonl.partial", ["partial_bytes"] = 7 };
        chain.Add("chain_recovered", recovered);
        chain.Add("chain_recovered", recovered);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "partial_line", ["partial_file"] = "audit-000001.jsonl.partial.2", ["partial_bytes"] = 3 });
        chain.Add("gateway_start");
        chain.WriteTo(_folder);
        File.WriteAllText(Path.Combine(_folder, "audit-000001.jsonl.partial"), "{\"seq\":");
        File.WriteAllText(Path.Combine(_folder, "audit-000001.jsonl.partial.2"), "{\"");

        var json = VerifyAsJson(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Empty(json.Warnings);
    }

    // Section 7.6 (T12): seq 5 to 7 were written but not yet on disk when an fsync failed; the writer recovered and
    // recorded that only seq 4 was known to be synced.
    private static TestChain LossAfterFsyncFailure(JsonObject recovered)
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Decisions(3);
        chain.Add("chain_recovered", recovered);
        chain.Decisions(2);
        chain.FileNamed(_first).Lines.RemoveRange(5, 3);
        return chain;
    }

    [Fact]
    public void GapAfterTheLastSyncedSeqOfALaterFsyncRecordIsAPossibleLoss()
    {
        LossAfterFsyncFailure(new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 4 }).WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, 8);
        Assert.Equal(
            $"seq 5 to 7 are missing, and the chain_recovered entry at {_first} line 6 records a failed fsync with last_synced_seq 4: a possible loss after a recorded fsync failure, not tampering (section 7.6)",
            json.Problem.GetProperty("detail").GetString());
    }

    [Fact]
    public void SameGapWithoutAnFsyncRecordIsAMissingEntry()
    {
        LossAfterFsyncFailure(new JsonObject { ["reason"] = "partial_line", ["partial_file"] = "audit-000001.jsonl.partial", ["partial_bytes"] = 4 })
            .WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("missing_entry", _first, 6, 8);
    }

    [Fact]
    public void GapBeforeTheLastSyncedSeqIsAMissingEntry()
    {
        // Seq 5 was synced, so its loss is not explained by the fsync failure.
        LossAfterFsyncFailure(new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 5 }).WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("missing_entry", _first, 6, 8);
    }

    [Fact]
    public void FsyncRecordFurtherOnExplainsTheBreak()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Decisions(3);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 4 });
        chain.Decisions(2);

        // seq 5 and 6 are gone; seq 7 survived, and the record follows it.
        chain.FileNamed(_first).Lines.RemoveRange(5, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, 7);
        Assert.Contains($"at {_first} line 7 records a failed fsync", json.Problem.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void FsyncRecordBeforeTheBreakDoesNotExplainIt()
    {
        var chain = new TestChain().Start();
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 1 });
        chain.Decisions(5);
        chain.FileNamed(_first).Lines.RemoveAt(4);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("missing_entry", _first, 5, 5);
    }

    // With no seq missing, a failed fsync does not explain a prev_hash that names another hash: the entry before was
    // rewritten.
    [Fact]
    public void ConsecutiveSeqBreakBeforeAnFsyncRecordIsAChangedEntry()
    {
        var chain = new TestChain().Start().Decisions(5);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 4 });
        chain.Decisions(1);
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = TestChain.Rewrite(lines[5], entry => entry["decision"] = "allow");
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("changed_entry", _first, 6, 5);
    }

    // The first sync of a new chain failed, so no entry was known to be on disk: chain_start and gateway_start are gone.
    [Fact]
    public void LossAtTheFirstEntryBeforeAnFsyncRecordIsAPossibleLoss()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed" });
        chain.Decisions(1);
        chain.FileNamed(_first).Lines.RemoveRange(0, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 1, 2);
        Assert.Equal(
            $"seq 0 to 1 are missing, and the chain_recovered entry at {_first} line 3 records a failed fsync with no last_synced_seq: a possible loss after a recorded fsync failure, not tampering (section 7.6)",
            json.Problem.GetProperty("detail").GetString());
    }

    // A rotation's file_rotated, at seq 5, was written after the last synced entry and lost with the entry after it.
    [Fact]
    public void LossOfFileRotatedBeforeAnFsyncRecordIsAPossibleLoss()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 4 });
        chain.FileNamed(_second).Lines.RemoveRange(0, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _second, 1, 7);
        Assert.StartsWith(
            $"seq 5 to 6 are missing, and the chain_recovered entry at {_second} line 2 records a failed fsync with last_synced_seq 4",
            json.Problem.GetProperty("detail").GetString(),
            StringComparison.Ordinal);
    }

    // Checked on its own, the file shows no seq before the gap, so only a record of a failed fsync with nothing synced
    // explains it.
    [Theory]
    [InlineData(false, "possible_loss_after_fsync_failure")]
    [InlineData(true, "break_between_files")]
    public void LossOfFileRotatedInAFileCheckedOnItsOwn(bool withLastSyncedSeq, string type)
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        var recovered = new JsonObject { ["reason"] = "fsync_failed" };
        if (withLastSyncedSeq)
        {
            recovered["last_synced_seq"] = 4;
        }

        chain.Add("chain_recovered", recovered);
        chain.FileNamed(_second).Lines.RemoveAt(0);
        chain.WriteTo(_folder);

        VerifyAsJson(LogPath(_folder, 2)).AssertProblem(type, _second, 1, 6);
    }

    // A new chain whose first sync failed records no last_synced_seq: no entry was known to be on disk.
    [Fact]
    public void FsyncRecordWithoutLastSyncedSeqExplainsAnyEarlierBreak()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed" });
        chain.FileNamed(_first).Lines.RemoveAt(2);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("possible_loss_after_fsync_failure", _first, 3, 3);
    }

    // seq 6 and 7, after the file_rotated at seq 5, are lost; the record at seq 8 says seq 5 was synced.
    [Fact]
    public void GapInARotatedFileBeforeAnFsyncRecordIsAPossibleLoss()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.Rotate();
        chain.Decisions(2);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["last_synced_seq"] = 5 });
        chain.FileNamed(_second).Lines.RemoveRange(1, 2);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("possible_loss_after_fsync_failure", _second, 2, 8);
    }

    // Section 7.8: a crash after a failed fsync can leave the lost writes as NUL bytes. seq 0 to 4 on lines 1 to 5, seq 5
    // to 7 on lines 6 to 8, the record of the failed fsync at seq 8 on line 9, and seq 9 and 10 after it.
    private static TestChain LostWrites(JsonObject recovered)
    {
        var chain = new TestChain().Start().Decisions(6);
        chain.Add("chain_recovered", recovered);
        chain.Decisions(2);
        return chain;
    }

    private static JsonObject FsyncFailed(long lastSyncedSeq) =>
        new() { ["reason"] = "fsync_failed", ["last_synced_seq"] = lastSyncedSeq };

    private static string Nuls(int count) => new('\0', count);

    // seq 5 to 7 are lost, and the record was written straight after the hole, on the same line.
    [Fact]
    public void NulsBeforeAnFsyncRecordAfterItsLastSyncedSeqAreAPossibleLoss()
    {
        var chain = LostWrites(FsyncFailed(4));
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(300) + lines[8];
        lines.RemoveRange(6, 3);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, 8);
        Assert.Equal(
            $"the line starts with 300 NUL bytes, where writes were lost, before seq 8, and the chain_recovered entry at {_first} line 6 records a failed fsync with last_synced_seq 4: a possible loss after a recorded fsync failure, not tampering (section 7.6)",
            json.Problem.GetProperty("detail").GetString());
    }

    // The bytes after the NULs are checked as the entry after the hole: seq 5 and 6 are lost, seq 7 survived.
    [Fact]
    public void NulsFollowedByAnEntryAreAPossibleLossUpToThatEntry()
    {
        var chain = LostWrites(FsyncFailed(4));
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(200) + lines[7];
        lines.RemoveRange(6, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, 7);
        Assert.StartsWith(
            $"the line starts with 200 NUL bytes, where writes were lost, before seq 7, and the chain_recovered entry at {_first} line 7 records a failed fsync with last_synced_seq 4",
            json.Problem.GetProperty("detail").GetString(),
            StringComparison.Ordinal);
    }

    // An entry after the NULs whose seq does not follow the one before is no hole's end.
    [Fact]
    public void NulsFollowedByAnEarlierEntryAreBadJson()
    {
        var chain = LostWrites(FsyncFailed(4));
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(10) + lines[4];
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("bad_json", _first, 6, null);
    }

    [Fact]
    public void LineOfOnlyNulsBeforeAnFsyncRecordIsAPossibleLoss()
    {
        var chain = LostWrites(FsyncFailed(4));
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(500);
        lines.RemoveRange(6, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, null);
        Assert.Equal(
            $"the line is 500 NUL bytes, where writes were lost, and the chain_recovered entry at {_first} line 7 records a failed fsync with last_synced_seq 4: a possible loss after a recorded fsync failure, not tampering (section 7.6)",
            json.Problem.GetProperty("detail").GetString());
    }

    // The hole ended part way through an entry: the rest of that entry is on the line, and the next line follows on.
    [Fact]
    public void NulsFollowedByTheTailOfALostEntryAreAPossibleLoss()
    {
        var chain = LostWrites(FsyncFailed(4));
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(100) + lines[7][40..];
        lines.RemoveRange(6, 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("possible_loss_after_fsync_failure", _first, 6, null);
        Assert.StartsWith(
            $"the line starts with 100 NUL bytes, where writes were lost, followed by bytes that are not an entry, and the chain_recovered entry at {_first} line 7",
            json.Problem.GetProperty("detail").GetString(),
            StringComparison.Ordinal);
    }

    // As for a seq gap: with no record of a failed fsync, or one that says the entry before the hole was not the last
    // synced, the NULs are bad JSON.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public void NulLineThatNoFsyncRecordExplainsIsBadJson(bool withRemainder, bool recordSyncedPastTheHole)
    {
        var chain = LostWrites(recordSyncedPastTheHole
            ? FsyncFailed(5)
            : new JsonObject { ["reason"] = "partial_line", ["partial_file"] = "audit-000001.jsonl.partial", ["partial_bytes"] = 4 });
        var lines = chain.FileNamed(_first).Lines;
        lines[5] = Nuls(300) + (withRemainder ? lines[8] : string.Empty);
        lines.RemoveRange(6, withRemainder ? 3 : 2);
        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);

        json.AssertProblem("bad_json", _first, 6, null);
        Assert.StartsWith("the line is not allowed input (", json.Problem.GetProperty("detail").GetString(), StringComparison.Ordinal);
    }

    // The first sync of a new chain failed, so nothing was known to be on disk, and the hole starts the chain.
    [Fact]
    public void NulsAtTheStartOfTheChainBeforeARecordWithNothingSyncedAreAPossibleLoss()
    {
        var chain = new TestChain().Start().Decisions(2);
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed" });
        chain.Decisions(1);
        var lines = chain.FileNamed(_first).Lines;
        lines[0] = Nuls(64) + lines[4];
        lines.RemoveRange(1, 4);
        chain.WriteTo(_folder);

        VerifyAsJson(_folder).AssertProblem("possible_loss_after_fsync_failure", _first, 1, 4);
    }

    private static void AppendBytes(string path, byte[] bytes)
    {
        using var stream = new FileStream(path, FileMode.Append, FileAccess.Write);
        stream.Write(bytes);
    }

    [Fact]
    public void ManyWarningsAreCountedButOnlyTheFirstAreListed()
    {
        var chain = new TestChain().Start();
        var late = new DateTimeOffset(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
        var early = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        for (var i = 0; i < 210; i++)
        {
            chain.Add("decision", new JsonObject { ["n"] = i }, ts: i % 2 == 0 ? late : early);
        }

        chain.WriteTo(_folder);

        var json = VerifyAsJson(_folder);
        var text = RunVerify(_folder);

        Assert.Equal(0, json.ExitCode);
        Assert.Equal(100, json.Warnings.Length);
        Assert.Equal(105, json.Root.GetProperty("warning_count").GetInt32());
        Assert.Contains($"warning: 5 more warnings not shown{Environment.NewLine}", text.Stdout, StringComparison.Ordinal);
    }
}
