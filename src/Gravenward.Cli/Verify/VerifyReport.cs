namespace Gravenward.Cli.Verify;

/// <summary>The names the verify tool reports, in text and in <c>--json</c> (VER-2, VER-3, AUD-14).</summary>
internal static class VerifyNames
{
    // VER-2 problem types. The first one found stops the chain check.
    public const string BadJson = "bad_json";
    public const string ChangedEntry = "changed_entry";
    public const string MissingEntry = "missing_entry";
    public const string ReorderedEntry = "reordered_entry";
    public const string BreakBetweenFiles = "break_between_files";

    /// <summary>Section 7.6: entries missing after a recorded fsync failure, reported as a possible loss, not tampering.</summary>
    public const string PossibleLossAfterFsyncFailure = "possible_loss_after_fsync_failure";

    // Warnings, which leave the exit code at 0.
    public const string TsBackwards = "ts_backwards";
    public const string PartialLastLine = "partial_last_line";
    public const string UnrecordedPartial = "unrecorded_partial";

    // VER-3 anchor categories. hash_differs, missing_from_chain and log_missing are problems.
    public const string Matched = "matched";
    public const string HashDiffers = "hash_differs";
    public const string MissingFromChain = "missing_from_chain";
    public const string OutsideRetainedLog = "outside_retained_log";

    /// <summary>A file checked on its own: anchors outside its seq range, which other files of the chain hold.</summary>
    public const string OutsideCheckedFile = "outside_checked_file";
    public const string OtherInstance = "other_instance";
    public const string NotChecked = "not_checked";
    public const string LogMissing = "log_missing";
}

/// <summary>
/// A problem or a warning: its type, the file's name (never its folder), the 1-based line and the entry's seq where
/// known, and a detail that names fields and seq numbers but never other entry contents.
/// </summary>
internal sealed record VerifyFinding(string Type, string File, long? Line, long? Seq, string Detail);

/// <summary>An anchor that is a problem, or, for log_missing, the other instance and how many anchors name it.</summary>
internal sealed record AnchorProblem(string Type, string InstanceId, long? Seq, long Line, int Anchors);

/// <summary>Anchors for an instance other than the chain's, and the anchors file line of the first one.</summary>
internal sealed record OtherInstanceAnchors(string InstanceId, int Anchors, long FirstLine);

/// <summary>VER-3: how the anchors compare with the chain. Distinct anchors are counted, a repeated one once.</summary>
internal sealed record AnchorReport
{
    public int Matched { get; init; }

    public int HashDiffers { get; init; }

    public int MissingFromChain { get; init; }

    public int OutsideRetainedLog { get; init; }

    public int OutsideCheckedFile { get; init; }

    public int OtherInstance { get; init; }

    /// <summary>Anchors above the point where a chain problem stopped the check.</summary>
    public int NotChecked { get; init; }

    /// <summary>With <c>--all-instances</c>: how many other instances have anchors but no chain here.</summary>
    public int LogMissing { get; init; }

    /// <summary>The first problems, in anchors file order; <see cref="ProblemCount"/> counts them all.</summary>
    public required IReadOnlyList<AnchorProblem> Problems { get; init; }

    public int ProblemCount { get; init; }

    /// <summary>The first other instances, by their first anchor; <see cref="OtherInstanceCount"/> counts them all.</summary>
    public required IReadOnlyList<OtherInstanceAnchors> OtherInstances { get; init; }

    public int OtherInstanceCount { get; init; }

    public bool AllInstances { get; init; }
}

internal sealed record VerifyReport
{
    /// <summary>The first chain problem (VER-2), or null when the chain checked out.</summary>
    public VerifyFinding? Problem { get; init; }

    /// <summary>The first warnings; <see cref="WarningCount"/> counts them all.</summary>
    public required IReadOnlyList<VerifyFinding> Warnings { get; init; }

    public int WarningCount { get; init; }

    /// <summary>Log files read, up to the one where a problem stopped the check.</summary>
    public int Files { get; init; }

    /// <summary>Entries that passed every check.</summary>
    public long Entries { get; init; }

    public long? FirstSeq { get; init; }

    public long? LastSeq { get; init; }

    /// <summary>The chain's instance: that of the folder's <c>instance_id</c> file when it reads, and otherwise its entries'.</summary>
    public string? InstanceId { get; init; }

    /// <summary>A folder with an <c>instance_id</c> file and no log file yet (section 7.5).</summary>
    public bool NoLogFiles { get; init; }

    /// <summary>Null without <c>--anchors</c>.</summary>
    public AnchorReport? Anchors { get; init; }

    public bool HasProblem => Problem is not null || Anchors is { ProblemCount: > 0 };
}
