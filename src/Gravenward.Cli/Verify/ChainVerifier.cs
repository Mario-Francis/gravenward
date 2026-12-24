using System.Globalization;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using static Gravenward.Cli.Verify.VerifyNames;

namespace Gravenward.Cli.Verify;

/// <summary>A log file to check: its path, name, number when the name is a log file name, and length when listed.</summary>
internal sealed record LogFile(string Path, string Name, int? Number, long Length);

/// <summary>A file the verify tool cannot read, or an input it cannot use (exit code 2, VER-4).</summary>
internal sealed class VerifyInputException : Exception
{
    public VerifyInputException()
        : base("the input cannot be read")
    {
    }

    public VerifyInputException(string message)
        : base(message)
    {
    }

    public VerifyInputException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>A usage error found only once the input is looked at (exit code 2, VER-4).</summary>
internal sealed class VerifyUsageException : Exception
{
    public VerifyUsageException()
        : base("the input cannot be used this way")
    {
    }

    public VerifyUsageException(string message)
        : base(message)
    {
    }

    public VerifyUsageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// VER-1 to VER-3 and AUD-14: checks log files as one chain, in the order given, line by line without loading a file
/// whole, and stops at the first problem (VER-2). Files are only ever opened for reading, shared with a gateway that
/// may be writing them, and the lock file and the owner record are never touched (VER-5, section 7.5). Anchors are
/// compared with the entries as they are read.
/// </summary>
internal sealed class ChainVerifier
{
    /// <summary>The most warnings listed; all are counted.</summary>
    public const int MaxWarningsListed = 100;

    /// <summary>The most anchor problems and other instances listed; all are counted.</summary>
    public const int MaxAnchorsListed = 10;

    private const int _maxShownLength = 200;

    private readonly IReadOnlyList<LogFile> _files;
    private readonly string? _folder;
    private readonly string? _folderInstanceId;
    private readonly IReadOnlyList<Anchor> _anchors;
    private readonly bool _instanceFolder;
    private readonly AnchorState[] _anchorStates;
    private readonly int _lastNonEmptyFile;
    private readonly List<VerifyFinding> _warnings = [];
    private readonly HashSet<string> _recordedPartials = new(StringComparer.Ordinal);
    private Dictionary<long, List<int>>? _anchorsBySeq;
    private int _warningCount;
    private string? _instanceId;
    private Accepted? _previous;
    private long? _firstSeq;
    private long _entries;
    private int _filesRead;
    private VerifyFinding? _problem;
    private bool _otherInstanceThanFolder;
    private string _reading = string.Empty;

    private ChainVerifier(
        IReadOnlyList<LogFile> files,
        string? folder,
        string? folderInstanceId,
        IReadOnlyList<Anchor> anchors,
        bool instanceFolder)
    {
        _files = files;
        _folder = folder;
        _folderInstanceId = folderInstanceId;
        _anchors = anchors;
        _instanceFolder = instanceFolder;
        _anchorStates = new AnchorState[anchors.Count];
        _lastNonEmptyFile = -1;
        for (var i = 0; i < files.Count; i++)
        {
            if (files[i].Length > 0)
            {
                _lastNonEmptyFile = i;
            }
        }
    }

    private enum AnchorState
    {
        Unseen,
        Matched,
        Differs,
    }

    /// <summary>
    /// Checks <paramref name="files"/> as one chain. <paramref name="folder"/> is set when they are an audit folder's log
    /// files, in number order: the numbers must then follow on, and <c>.partial</c> files there are checked too. There
    /// may be none, when the folder has only its <c>instance_id</c> (section 7.5). <paramref name="folderInstanceId"/> is
    /// the folder's <c>instance_id</c>, when it reads: every entry must then be of that instance, and anchors are compared
    /// for it. <paramref name="anchors"/> is null without <c>--anchors</c>. <paramref name="instanceFolder"/> is set for
    /// one of the instance folders that <c>--all-instances</c> checks, where log files with no <c>instance_id</c> file
    /// are a problem.
    /// </summary>
    /// <exception cref="VerifyInputException">A file cannot be read.</exception>
    public static VerifyReport Verify(
        IReadOnlyList<LogFile> files,
        string? folder,
        string? folderInstanceId,
        IReadOnlyList<Anchor>? anchors,
        bool instanceFolder = false)
    {
        ArgumentNullException.ThrowIfNull(files);
        var verifier = new ChainVerifier(files, folder, folderInstanceId, anchors ?? Array.Empty<Anchor>(), instanceFolder);
        try
        {
            verifier.Run();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new VerifyInputException($"cannot read {verifier._reading}: {ex.Message}", ex);
        }

        return verifier.Report(anchors is not null);
    }

    /// <summary>
    /// The instance_id of the first entry of the first log file that holds one, when that line passes every line check;
    /// null otherwise. For a folder with log files and no <c>instance_id</c> file.
    /// </summary>
    /// <exception cref="IOException">A file cannot be read.</exception>
    public static string? PeekInstanceId(IReadOnlyList<LogFile> files)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (files.FirstOrDefault(file => file.Length > 0) is not { } first)
        {
            return null;
        }

        using var reader = new LogLineReader(first.Path, 0, AuditWriter.MaxLineBytes);
        return reader.Next() == LogLineKind.Line ? TryReadEntry(reader.Line)?.InstanceId : null;
    }

    private void Run()
    {
        // Section 7.8: in a folder of instance folders, the instance_id file is what names a folder's instance. The
        // instance its entries name is kept, so that its anchors are reported as not checked rather than as a log missing.
        if (_instanceFolder && _folderInstanceId is null && _folder is not null)
        {
            _reading = Show(_folder);
            if (PeekInstanceId(_files) is { } peeked)
            {
                StartInstance(peeked);
            }

            Fail(BreakBetweenFiles, AuditFolder.InstanceIdFileName, null, null,
                "the folder holds log files but no readable instance_id file, which names the folder's instance (section 7.5)");
            return;
        }

        for (var index = 0; index < _files.Count; index++)
        {
            var file = _files[index];
            if (_folder is not null && index > 0 && file.Number != _files[index - 1].Number + 1)
            {
                Fail(BreakBetweenFiles, file.Name, file.Length > 0 ? 1 : null, null, MissingFiles(_files[index - 1].Number!.Value, file.Number!.Value));
                return;
            }

            _filesRead++;
            if (!CheckFile(index))
            {
                return;
            }
        }

        if (_folder is not null)
        {
            CheckPartialFiles(_folder);
        }
    }

    private bool CheckFile(int index)
    {
        var file = _files[index];
        using var reader = Open(file, 0);
        long line = 0;
        while (true)
        {
            switch (reader.Next())
            {
                case LogLineKind.End:
                    return line > 0 || index >= _lastNonEmptyFile
                        || Fail(BreakBetweenFiles, file.Name, null, null, "the file is empty, but a later file holds entries (AUD-7)");

                case LogLineKind.Partial:
                    line++;
                    if (reader.Length > AuditWriter.MaxLineBytes)
                    {
                        return Fail(BadJson, file.Name, line, null, Invariant(
                            $"{reader.Length} bytes after the last LF are more than the {AuditWriter.MaxLineBytes} bytes an entry can take, so they are not a partly written entry (AUD-12)"));
                    }

                    if (index >= _lastNonEmptyFile)
                    {
                        // AUD-12: a crash, or a write in progress; the gateway moves the bytes aside when it next starts.
                        Warn(PartialLastLine, file.Name, line, null, Invariant(
                            $"{reader.Length} bytes after the last LF are a partly written line, which the gateway moves to a .partial file when it starts (AUD-12)"));
                        return true;
                    }

                    return Fail(BadJson, file.Name, line, null, Invariant(
                        $"{reader.Length} bytes after the last LF are a partly written line, but a later file holds entries (AUD-12)"));

                case LogLineKind.TooLong:
                    line++;
                    return Fail(BadJson, file.Name, line, null, Invariant(
                        $"the line is {reader.Length} bytes long, more than the {AuditWriter.MaxLineBytes} bytes an entry can take"));

                default:
                    line++;
                    if (!CheckEntry(index, reader, line))
                    {
                        return false;
                    }

                    break;
            }
        }
    }

    private bool CheckEntry(int index, LogLineReader reader, long line)
    {
        var file = _files[index];
        if (reader.Line is [0, ..] && ExplainNulLine(index, reader, line) is { } loss)
        {
            return Fail(PossibleLossAfterFsyncFailure, file.Name, line, loss.Seq, loss.Detail);
        }

        EntryFields? entry;
        var status = EntryHash.CheckLineAndParse(reader.Line, out var error, out var document);
        using (document)
        {
            if (status == AuditLineStatus.BadJson)
            {
                return Fail(BadJson, file.Name, line, null, Invariant($"the line is not allowed input ({error}, section 7.3)"));
            }

            var root = document!.RootElement;
            if (status != AuditLineStatus.Ok)
            {
                return Fail(ChangedEntry, file.Name, line, EntryFields.ReadSeq(root), ChangedLine(status));
            }

            if (!EntryFields.TryRead(root, out entry, out var missing))
            {
                return Fail(ChangedEntry, file.Name, line, EntryFields.ReadSeq(root),
                    $"the entry has no valid {missing}, which every entry has (section 7.2)");
            }
        }

        if (!CheckLink(index, reader, line, entry!))
        {
            return false;
        }

        Accept(file, line, entry!);
        return true;
    }

    private bool CheckLink(int index, LogLineReader reader, long line, EntryFields entry)
    {
        var file = _files[index];
        if (_instanceId is null)
        {
            // A log put in place of the folder's own, from another instance, is valid on its own.
            if (_folderInstanceId is { } folderInstanceId && !string.Equals(entry.InstanceId, folderInstanceId, StringComparison.Ordinal))
            {
                _otherInstanceThanFolder = true;
                return Fail(BreakBetweenFiles, file.Name, line, entry.Seq, "its instance_id differs from the folder's instance_id file (AUD-6)");
            }

            StartInstance(entry.InstanceId);
        }
        else if (!string.Equals(entry.InstanceId, _instanceId, StringComparison.Ordinal))
        {
            // At the start of a later file, the whole file is likely another instance's.
            return Fail(line == 1 ? BreakBetweenFiles : ChangedEntry, file.Name, line, entry.Seq,
                "its instance_id differs from that of the entries before it (AUD-6)");
        }

        if (_previous is not { } previous)
        {
            return CheckFirstEntry(index, reader, line, entry);
        }

        return line == 1
            ? CheckFileStart(index, reader, line, entry, previous)
            : CheckNext(index, reader, line, entry, previous);
    }

    // The first entry checked. Older files may have been removed for retention (section 3.2), so the chain may start
    // at any seq, except in the first file of a chain, which starts with chain_start at seq 0 (AUD-5). Entries missing at
    // the start are looked at as CheckNext looks at a gap, as if seq -1 came before them.
    private bool CheckFirstEntry(int index, LogLineReader reader, long line, EntryFields entry)
    {
        var file = _files[index];
        if (entry.Seq == 0
            && !(string.Equals(entry.Type, AuditFields.ChainStart, StringComparison.Ordinal)
                && string.Equals(entry.PrevHash, EntryHash.ZeroHash, StringComparison.Ordinal)))
        {
            return Fail(ChangedEntry, file.Name, line, entry.Seq, "the entry at seq 0 is not chain_start with a prev_hash of 64 zeros (AUD-5)");
        }

        if (file.Number == AuditFolder.FirstLogNumber && entry.Seq != 0)
        {
            var found = LookAhead(index, reader, line, -1, entry.Seq, entry, findReordered: true);
            if (found.Reordered is { } later)
            {
                return Fail(ReorderedEntry, file.Name, line, entry.Seq, Reordered(entry.Seq, later));
            }

            var missing = MissingSeqs(0, entry.Seq - 1);
            return found.FsyncRecord is { } fsyncRecord
                ? Fail(PossibleLossAfterFsyncFailure, file.Name, line, entry.Seq, PossibleLoss(missing, fsyncRecord))
                : Fail(MissingEntry, file.Name, line, entry.Seq, Invariant(
                    $"{missing}: {file.Name} is the first file of a chain, which starts at seq 0 (AUD-4, AUD-5)"));
        }

        var number = file.Number ?? 0;
        if (number > AuditFolder.FirstLogNumber || entry.IsFileRotated)
        {
            // The file's file_rotated, and maybe more, is missing; the seq before them is not known.
            if (!entry.IsFileRotated && entry.Seq > 0
                && LookAhead(index, reader, line, -1, entry.Seq, entry, findReordered: false).FsyncRecord is { } fsyncRecord)
            {
                return Fail(PossibleLossAfterFsyncFailure, file.Name, line, entry.Seq,
                    PossibleLoss($"{file.Name} does not begin with file_rotated", fsyncRecord));
            }

            var oldFile = number > AuditFolder.FirstLogNumber ? AuditFolder.LogFileName(number - 1) : null;
            return CheckRotatedStart(file, line, entry, oldFile);
        }

        return true;
    }

    // AUD-7, section 7.6: every log file after the first begins with file_rotated, which names the file before it and
    // whose old_last_hash equals its own prev_hash, so the file can be checked on its own.
    private bool CheckRotatedStart(LogFile file, long line, EntryFields entry, string? oldFile)
    {
        if (!entry.IsFileRotated)
        {
            return Fail(BreakBetweenFiles, file.Name, line, entry.Seq,
                $"{file.Name} does not begin with file_rotated, as every log file after the first does (AUD-7)");
        }

        if (oldFile is not null && !string.Equals(entry.OldFile, oldFile, StringComparison.Ordinal))
        {
            return Fail(BreakBetweenFiles, file.Name, line, entry.Seq, $"its file_rotated entry does not name {oldFile} as old_file (AUD-7)");
        }

        if (!string.Equals(entry.OldLastHash, entry.PrevHash, StringComparison.Ordinal))
        {
            return Fail(BreakBetweenFiles, file.Name, line, entry.Seq,
                "its file_rotated entry has an old_last_hash that is not its prev_hash (section 7.6)");
        }

        return true;
    }

    // The first entry of a file after the first one checked in a folder: file_rotated, linked to the last entry of the
    // file before (AUD-7).
    private bool CheckFileStart(int index, LogLineReader reader, long line, EntryFields entry, Accepted previous)
    {
        var file = _files[index];
        var before = _files[index - 1].Name;

        // The file_rotated entry itself may be among the entries lost after a failed fsync.
        if (entry.Seq > previous.Seq + 1
            && LookAhead(index, reader, line, previous.Seq, entry.Seq, entry, findReordered: false).FsyncRecord is { } fsyncRecord)
        {
            return Fail(PossibleLossAfterFsyncFailure, file.Name, line, entry.Seq,
                PossibleLoss(MissingSeqs(previous.Seq + 1, entry.Seq - 1), fsyncRecord));
        }

        if (!CheckRotatedStart(file, line, entry, before))
        {
            return false;
        }

        if (entry.Seq != previous.Seq + 1)
        {
            return Fail(BreakBetweenFiles, file.Name, line, entry.Seq, Invariant(
                $"its file_rotated entry is at seq {entry.Seq}, but {before} ends at seq {previous.Seq} (AUD-4, AUD-7)"));
        }

        if (!string.Equals(entry.PrevHash, previous.Hash, StringComparison.Ordinal))
        {
            // As within a file: the last entry of the file before was rewritten with its hash.
            return Fail(ChangedEntry, previous.File, previous.Line, previous.Seq, Invariant(
                $"its hash is not the old_last_hash of the file_rotated entry after it, at {file.Name} line {line} (AUD-3, AUD-7)"));
        }

        return true;
    }

    // AUD-3, AUD-4: seq up by exactly 1, and prev_hash the hash of the entry before.
    private bool CheckNext(int index, LogLineReader reader, long line, EntryFields entry, Accepted previous)
    {
        var file = _files[index];
        if (entry.Seq <= previous.Seq)
        {
            return Fail(ReorderedEntry, file.Name, line, entry.Seq, entry.Seq == previous.Seq
                ? Invariant($"seq {entry.Seq} repeats that of the entry before it (AUD-4)")
                : Invariant($"seq {entry.Seq} comes after seq {previous.Seq} (AUD-4)"));
        }

        if (entry.Seq > previous.Seq + 1)
        {
            var found = LookAhead(index, reader, line, previous.Seq, entry.Seq, entry, findReordered: true);
            if (found.Reordered is { } later)
            {
                return Fail(ReorderedEntry, file.Name, line, entry.Seq, Reordered(entry.Seq, later));
            }

            var missing = MissingSeqs(previous.Seq + 1, entry.Seq - 1);
            return found.FsyncRecord is { } fsyncRecord
                ? Fail(PossibleLossAfterFsyncFailure, file.Name, line, entry.Seq, PossibleLoss(missing, fsyncRecord))
                : Fail(MissingEntry, file.Name, line, entry.Seq, Invariant($"{missing} (AUD-4)"));
        }

        // With no seq missing, a failed fsync does not explain the break (section 7.6).
        if (!string.Equals(entry.PrevHash, previous.Hash, StringComparison.Ordinal))
        {
            // Rewriting an entry and its hash leaves the next entry's prev_hash naming the old hash.
            return Fail(ChangedEntry, previous.File, previous.Line, previous.Seq, Invariant(
                $"its hash is not the prev_hash of the entry after it, at line {line} (AUD-3)"));
        }

        return true;
    }

    // Reads on from the line after the current one to the end of the chain, for a gap between afterSeq and nextSeq that
    // the current line starts: an entry with a seq between the two, which shows they were reordered rather than lost; and
    // a chain_recovered with reason fsync_failed that could explain the gap (section 7.6), which may be the current entry
    // itself. Only lines that pass every line check and belong to the chain's instance count, and those checks are run
    // only on lines whose seq, type and instance_id make them one of the two. With no instance known yet, any instance
    // counts.
    private (Found? Reordered, Found? FsyncRecord) LookAhead(
        int index,
        LogLineReader reader,
        long line,
        long afterSeq,
        long nextSeq,
        EntryFields? current,
        bool findReordered)
    {
        Found? fsync = current is not null && ExplainsBreak(current, afterSeq, nextSeq) ? new Found(_files[index].Name, line, current) : null;
        if (fsync is not null && !findReordered)
        {
            return (null, fsync);
        }

        var instanceId = _instanceId ?? _folderInstanceId ?? current?.InstanceId;
        for (var i = index; i < _files.Count; i++)
        {
            var file = _files[i];
            var lineNumber = i == index ? line : 0;
            using var ahead = Open(file, i == index ? reader.Position : 0);
            for (var kind = ahead.Next(); kind is LogLineKind.Line or LogLineKind.TooLong; kind = ahead.Next())
            {
                lineNumber++;
                if (kind != LogLineKind.Line || !EntryFields.TryPeek(ahead.Line, instanceId, out var seq, out var isChainRecovered))
                {
                    continue;
                }

                var mayBeReordered = findReordered && seq > afterSeq && seq < nextSeq;
                var mayExplain = fsync is null && isChainRecovered && seq >= nextSeq;
                if (!(mayBeReordered || mayExplain)
                    || TryReadEntry(ahead.Line) is not { } later
                    || (instanceId is not null && !string.Equals(later.InstanceId, instanceId, StringComparison.Ordinal)))
                {
                    continue;
                }

                if (findReordered && later.Seq > afterSeq && later.Seq < nextSeq)
                {
                    return (new Found(file.Name, lineNumber, later), fsync);
                }

                if (fsync is null && ExplainsBreak(later, afterSeq, nextSeq))
                {
                    fsync = new Found(file.Name, lineNumber, later);
                    if (!findReordered)
                    {
                        return (null, fsync);
                    }
                }
            }
        }

        return (null, fsync);
    }

    // Section 7.8: a line that starts with NUL bytes is where writes were lost, as a crash after a failed fsync can leave
    // them, when a later chain_recovered with reason fsync_failed covers the entry before it, as for a seq gap. Bytes after
    // the NULs that are an entry of the chain are the entry after the hole, and may be that record; otherwise the hole
    // runs to the end of the line. Null when no such record explains the line, which is then bad JSON.
    private (long? Seq, string Detail)? ExplainNulLine(int index, LogLineReader reader, long line)
    {
        var bytes = reader.Line;
        var nuls = bytes.IndexOfAnyExcept((byte)0);
        var nulCount = nuls < 0 ? bytes.Length : nuls;
        var afterSeq = _previous?.Seq ?? -1;
        var chainInstance = _instanceId ?? _folderInstanceId;
        EntryFields? next = null;
        if (nuls >= 0 && TryReadEntry(bytes[nuls..]) is { } entry)
        {
            if (entry.Seq <= afterSeq
                || (chainInstance is not null && !string.Equals(entry.InstanceId, chainInstance, StringComparison.Ordinal)))
            {
                return null;
            }

            next = entry;
        }

        if (LookAhead(index, reader, line, afterSeq, next?.Seq ?? afterSeq + 1, next, findReordered: false).FsyncRecord is not { } fsyncRecord)
        {
            return null;
        }

        var hole = next is not null
            ? Invariant($"the line starts with {nulCount} NUL bytes, where writes were lost, before seq {next.Seq}")
            : nuls < 0
                ? Invariant($"the line is {nulCount} NUL bytes, where writes were lost")
                : Invariant($"the line starts with {nulCount} NUL bytes, where writes were lost, followed by bytes that are not an entry");
        return (next?.Seq, PossibleLoss(hole, fsyncRecord));
    }

    // Section 7.6: after a failed fsync, entries written after last_synced_seq may be gone from the disk. A recovery that
    // recorded no last_synced_seq knew of no entry on disk at all.
    private static bool ExplainsBreak(EntryFields entry, long afterSeq, long nextSeq) =>
        entry.IsFsyncFailedRecovery && (entry.LastSyncedSeq ?? -1) <= afterSeq && entry.Seq >= nextSeq;

    private static EntryFields? TryReadEntry(ReadOnlySpan<byte> line)
    {
        var status = EntryHash.CheckLineAndParse(line, out _, out var document);
        using (document)
        {
            return status == AuditLineStatus.Ok && EntryFields.TryRead(document!.RootElement, out var entry, out _) ? entry : null;
        }
    }

    private void Accept(LogFile file, long line, EntryFields entry)
    {
        // AUD-14: a warning only, since the host clock can step back.
        if (_previous is { Time: { } before } previous && entry.Time is { } time && time < before)
        {
            Warn(TsBackwards, file.Name, line, entry.Seq, Invariant(
                $"ts is earlier than that of the entry before it, at seq {previous.Seq}; keep the host clock synced (AUD-14)"));
        }

        if (_anchorsBySeq is not null && _anchorsBySeq.TryGetValue(entry.Seq, out var anchored))
        {
            foreach (var i in anchored)
            {
                _anchorStates[i] = string.Equals(_anchors[i].Hash, entry.Hash, StringComparison.Ordinal)
                    ? AnchorState.Matched
                    : AnchorState.Differs;
            }
        }

        if (string.Equals(entry.Type, AuditFields.ChainRecovered, StringComparison.Ordinal) && entry.PartialFile is { } partial)
        {
            _recordedPartials.Add(partial);
        }

        _previous = new Accepted(entry.Seq, entry.Hash, entry.Time, file.Name, line);
        _firstSeq ??= entry.Seq;
        _entries++;
    }

    private void StartInstance(string instanceId)
    {
        _instanceId = instanceId;
        var anchored = AnchorFile.NormalizeInstanceId(instanceId);
        for (var i = 0; i < _anchors.Count; i++)
        {
            if (string.Equals(_anchors[i].InstanceId, anchored, StringComparison.Ordinal))
            {
                _anchorsBySeq ??= new Dictionary<long, List<int>>();
                if (!_anchorsBySeq.TryGetValue(_anchors[i].Seq, out var list))
                {
                    list = [];
                    _anchorsBySeq.Add(_anchors[i].Seq, list);
                }

                list.Add(i);
            }
        }
    }

    // AUD-12: a partly written line moved aside is named by the chain_recovered entry that records the move. One that no
    // entry names is left by a stop between the move and the entry. Copies for files below the lowest one checked are
    // skipped, as their entries may have been removed with those files.
    private void CheckPartialFiles(string folder)
    {
        _reading = Show(folder);
        var lowest = _files.Count > 0 ? _files[0].Number ?? AuditFolder.FirstLogNumber : AuditFolder.FirstLogNumber;
        var names = Directory.EnumerateFiles(folder).Select(path => Path.GetFileName(path)).Order(StringComparer.Ordinal);
        foreach (var name in names)
        {
            if (AuditFolder.TryParsePartialFileName(name, out var number) && number >= lowest && !_recordedPartials.Contains(name))
            {
                Warn(UnrecordedPartial, name, null, null,
                    "no chain_recovered entry names this file as partial_file; the gateway may have stopped between moving a partly written line here and recording it (AUD-12)");
            }
        }
    }

    private LogLineReader Open(LogFile file, long offset)
    {
        _reading = Show(file.Name);
        return new LogLineReader(file.Path, offset, AuditWriter.MaxLineBytes);
    }

    private VerifyReport Report(bool withAnchors) => new()
    {
        Problem = _problem,
        Warnings = _warnings,
        WarningCount = _warningCount,
        Files = _filesRead,
        Entries = _entries,
        FirstSeq = _firstSeq,
        LastSeq = _previous?.Seq,
        InstanceId = _folderInstanceId ?? _instanceId,
        NoLogFiles = _files.Count == 0,
        Anchors = withAnchors ? AnchorResults() : null,
    };

    // VER-3. The chain's instance is the folder's, when its instance_id file reads. Anchors below the first entry present
    // are outside the retained log, since older files may have been removed for retention; above the last one they are
    // missing from the chain (cut short or replaced), unless a chain problem stopped the check before the end, when they
    // are not checked. A log of another instance holds none of the folder instance's entries. A file checked on its own
    // is only part of a chain, so anchors outside it are outside the checked file. Two anchors with one seq and two
    // hashes cannot both be right, so each that no entry matched differs, whether or not the chain holds that seq.
    private AnchorReport AnchorResults()
    {
        var chainInstanceId = _folderInstanceId ?? _instanceId;
        var chainInstance = chainInstanceId is null ? null : AnchorFile.NormalizeInstanceId(chainInstanceId);
        var completed = _problem is null || _otherInstanceThanFolder;
        var singleFile = _folder is null;
        var conflicts = ConflictingAnchors(chainInstance);
        int matched = 0, differs = 0, missing = 0, outside = 0, outsideFile = 0, other = 0, notChecked = 0;
        var problems = new List<AnchorProblem>();
        var others = new Dictionary<string, OtherInstanceAnchors>(StringComparer.Ordinal);
        var otherOrder = new List<string>();
        for (var i = 0; i < _anchors.Count; i++)
        {
            var anchor = _anchors[i];
            if (!string.Equals(anchor.InstanceId, chainInstance, StringComparison.Ordinal))
            {
                other++;
                if (others.TryGetValue(anchor.InstanceId, out var seen))
                {
                    others[anchor.InstanceId] = seen with { Anchors = seen.Anchors + 1 };
                }
                else
                {
                    others.Add(anchor.InstanceId, new OtherInstanceAnchors(anchor.InstanceId, 1, anchor.Line));
                    otherOrder.Add(anchor.InstanceId);
                }

                continue;
            }

            var conflict = conflicts.TryGetValue(i, out var otherLine)
                ? Invariant($"anchors line {otherLine} has another hash for this seq")
                : null;
            if (_anchorStates[i] == AnchorState.Matched)
            {
                matched++;
                continue;
            }

            if (_anchorStates[i] == AnchorState.Differs || conflict is not null)
            {
                differs++;
                problems.Add(new AnchorProblem(HashDiffers, anchor.InstanceId, anchor.Seq, anchor.Line, 1, conflict));
                continue;
            }

            var belowFirst = _firstSeq is { } first && anchor.Seq < first;
            if (singleFile && (belowFirst || completed))
            {
                outsideFile++;
            }
            else if (belowFirst)
            {
                outside++;
            }
            else if (completed && (_previous is null || anchor.Seq > _previous.Seq))
            {
                missing++;
                problems.Add(new AnchorProblem(MissingFromChain, anchor.InstanceId, anchor.Seq, anchor.Line, 1));
            }
            else
            {
                notChecked++;
            }
        }

        var otherInstances = otherOrder.Select(id => others[id]).ToList();
        problems.Sort(static (a, b) => a.Line.CompareTo(b.Line));
        return new AnchorReport
        {
            Matched = matched,
            HashDiffers = differs,
            MissingFromChain = missing,
            OutsideRetainedLog = outside,
            OutsideCheckedFile = outsideFile,
            OtherInstance = other,
            NotChecked = notChecked,
            Problems = [.. problems.Take(MaxAnchorsListed)],
            ProblemCount = problems.Count,
            OtherInstances = [.. otherInstances.Take(MaxAnchorsListed)],
            OtherInstanceCount = otherInstances.Count,
            AllInstances = _instanceFolder,
        };
    }

    // For each anchor of the chain's instance that shares its seq with an anchor of another hash (identical ones were
    // dropped when the file was read), the anchors file line of the first other one.
    private Dictionary<int, long> ConflictingAnchors(string? chainInstance)
    {
        var bySeq = new Dictionary<long, List<int>>();
        for (var i = 0; i < _anchors.Count; i++)
        {
            if (string.Equals(_anchors[i].InstanceId, chainInstance, StringComparison.Ordinal))
            {
                if (!bySeq.TryGetValue(_anchors[i].Seq, out var list))
                {
                    list = [];
                    bySeq.Add(_anchors[i].Seq, list);
                }

                list.Add(i);
            }
        }

        var conflicts = new Dictionary<int, long>();
        foreach (var list in bySeq.Values.Where(group => group.Count > 1))
        {
            foreach (var i in list)
            {
                conflicts.Add(i, _anchors[list.First(j => j != i)].Line);
            }
        }

        return conflicts;
    }

    private bool Fail(string type, string file, long? line, long? seq, string detail)
    {
        _problem = new VerifyFinding(type, file, line, seq, detail);
        return false;
    }

    private void Warn(string type, string file, long? line, long? seq, string detail)
    {
        _warningCount++;
        if (_warnings.Count < MaxWarningsListed)
        {
            _warnings.Add(new VerifyFinding(type, file, line, seq, detail));
        }
    }

    private static string ChangedLine(AuditLineStatus status) => status switch
    {
        AuditLineStatus.NotCanonical => "the line is not the canonical JSON of its entry, as when it was re-spaced or re-ordered (section 7.3)",
        AuditLineStatus.MissingHash => "the entry has no hash (AUD-3)",
        _ => "its hash does not match the entry (AUD-3)",
    };

    private static string MissingSeqs(long from, long to) => from == to
        ? Invariant($"seq {from} is missing")
        : Invariant($"seq {from} to {to} are missing");

    private static string MissingFiles(int before, int after) => after == before + 2
        ? $"{AuditFolder.LogFileName(before + 1)} is missing (AUD-7)"
        : $"{AuditFolder.LogFileName(before + 1)} to {AuditFolder.LogFileName(after - 1)} are missing (AUD-7)";

    private static string PossibleLoss(string missing, Found fsyncRecord)
    {
        var synced = fsyncRecord.Entry.LastSyncedSeq is { } lastSynced
            ? Invariant($"last_synced_seq {lastSynced}")
            : "no last_synced_seq";
        return Invariant(
            $"{missing}, and the chain_recovered entry at {fsyncRecord.File} line {fsyncRecord.Line} records a failed fsync with {synced}: a possible loss after a recorded fsync failure, not tampering (section 7.6)");
    }

    private static string Reordered(long seq, Found later) =>
        Invariant($"seq {seq} comes before seq {later.Seq}, which is at {later.File} line {later.Line} (AUD-4)");

    // File names and paths from arguments and folders: control characters replaced and the length capped.
    private static string Show(string value) => PolicyText.Show(value, _maxShownLength);

    private static string Invariant(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);

    private sealed record Accepted(long Seq, string Hash, DateTimeOffset? Time, string File, long Line);

    private sealed record Found(string File, long Line, EntryFields Entry)
    {
        public long Seq => Entry.Seq;
    }
}
