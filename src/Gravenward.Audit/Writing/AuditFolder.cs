using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

/// <summary>
/// The files in the audit folder: <c>instance_id</c> (AUD-6), <c>gravenward.lock</c> (AUD-13) and the log files
/// <c>audit-000001.jsonl</c> and on, numbered with six digits. A partly written last line moved aside goes to the log
/// file's name with <c>.partial</c> added (AUD-12), and <c>.write-check</c> is created and deleted to check that the
/// folder is writable (OPS-2); neither is a log file.
/// </summary>
public static class AuditFolder
{
    public const string InstanceIdFileName = "instance_id";
    public const string LockFileName = "gravenward.lock";
    public const string PartialSuffix = ".partial";
    public const string WriteCheckFileName = ".write-check";
    public const int FirstLogNumber = 1;
    public const int LastLogNumber = 999_999;

    private const string _logPrefix = "audit-";
    private const string _logSuffix = ".jsonl";
    private const int _logDigits = 6;

    // A lowercase UUID in "D" form and LF.
    private const int _instanceIdFileLength = 37;

    private const int _scanChunkBytes = 4096;

    // A line is at most MaxLineBytes long without its LF, so a partly written one is too, and the LF before a line is at
    // most one byte further back.
    private const long _lineScanBytes = AuditWriter.MaxLineBytes + 1L;

    public static string LogFileName(int number)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(number, FirstLogNumber);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(number, LastLogNumber);
        return string.Create(CultureInfo.InvariantCulture, $"{_logPrefix}{number:D6}{_logSuffix}");
    }

    /// <summary>True for <c>audit-</c>, six digits other than <c>000000</c> and <c>.jsonl</c>, exactly.</summary>
    public static bool TryParseLogFileName(string fileName, out int number)
    {
        ArgumentNullException.ThrowIfNull(fileName);
        number = 0;
        if (fileName.Length != _logPrefix.Length + _logDigits + _logSuffix.Length
            || !fileName.StartsWith(_logPrefix, StringComparison.Ordinal)
            || !fileName.EndsWith(_logSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        var digits = fileName.AsSpan(_logPrefix.Length, _logDigits);
        foreach (var c in digits)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        number = int.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture);
        return number >= FirstLogNumber;
    }

    /// <summary>
    /// Reads what a start needs, after the lock is held: nothing there yet, a first start to finish, the chain to
    /// continue and any partly written line to move aside first, or why the folder cannot be used. Nothing is changed
    /// here, so a folder that cannot be used is left as it was. A new chain is never started over log files that are
    /// already there (section 7.5).
    /// </summary>
    internal static AuditFolderInspection Inspect(string folder)
    {
        var instancePath = Path.Combine(folder, InstanceIdFileName);
        var hasInstanceId = File.Exists(instancePath);
        var logs = FindLogs(folder);
        if (!hasInstanceId)
        {
            return logs.Newest is null
                ? AuditFolderInspection.Empty
                : AuditFolderInspection.Failed($"the folder has audit log files but no {InstanceIdFileName} file ({instancePath})");
        }

        if (!TryReadInstanceId(instancePath, out var instanceId))
        {
            return AuditFolderInspection.Failed($"{instancePath} does not hold a lowercase UUID followed by LF");
        }

        // Section 7.5, unfinished first start: the first start writes instance_id, then opens the first log file, then
        // writes chain_start. No log file, or only an empty first one, means it stopped before chain_start, so no entry
        // and no anchor can exist for this instance_id yet.
        var firstLog = new FileInfo(Path.Combine(folder, LogFileName(FirstLogNumber)));
        var firstLogIsEmpty = firstLog.Exists && firstLog.Length == 0;
        if (logs.Newest is null || (logs.Count == 1 && firstLogIsEmpty))
        {
            return AuditFolderInspection.UnfinishedFirstStart(instanceId, firstLog.FullName);
        }

        // Section 7.5, missing pieces: an empty first log file beside other log files is not an unfinished first start.
        if (firstLogIsEmpty)
        {
            return AuditFolderInspection.Failed($"{firstLog.FullName} is empty but the folder has other audit log files");
        }

        var newest = logs.Newest!;
        var tail = ReadTail(newest);
        long seq;
        string hash;
        switch (tail.Status)
        {
            case LastLineStatus.Ok:
                var problem = CheckLastLine(newest, tail.LastLine, instanceId, out seq, out hash);
                return problem is null
                    ? AuditFolderInspection.Continue(instanceId, newest, seq + 1, hash, tail)
                    : AuditFolderInspection.Failed(problem);
            case LastLineStatus.TooLong:
                return AuditFolderInspection.Failed(TooLongProblem(newest));
            case LastLineStatus.PartialTooLong:
                return AuditFolderInspection.Failed(string.Create(
                    CultureInfo.InvariantCulture,
                    $"more than {AuditWriter.MaxLineBytes} bytes follow the last LF of {newest}, too many for a partly written line (AUD-12)"));
        }

        // No complete line: the file is empty, or holds only part of a line. The first log file alone is a first start
        // that stopped while writing chain_start: no entry was complete, so none can have been anchored (section 7.5).
        if (logs.Count == 1 && logs.NewestNumber == FirstLogNumber)
        {
            return AuditFolderInspection.UnfinishedFirstStart(instanceId, newest, tail);
        }

        // Otherwise a rotation stopped before the new file's first entry was complete: the chain goes on from the
        // file before (AUD-7, AUD-12).
        var contents = tail.Length == 0 ? "is empty" : "holds no complete line";
        if (logs.Lower is null)
        {
            return AuditFolderInspection.Failed(
                $"{newest} {contents} and the folder has no lower-numbered audit log file to continue the chain from");
        }

        var lower = logs.Lower!;
        var lowerTail = ReadTail(lower);
        string? lowerProblem;
        if (lowerTail.Status == LastLineStatus.Ok && lowerTail.PartialBytes == 0)
        {
            lowerProblem = CheckLastLine(lower, lowerTail.LastLine, instanceId, out seq, out hash);
        }
        else
        {
            seq = 0;
            hash = string.Empty;
            lowerProblem = lowerTail.Status switch
            {
                LastLineStatus.TooLong => TooLongProblem(lower),
                LastLineStatus.NoCompleteLine => $"{lower} holds no complete line",
                _ => $"the last line of {lower} has no LF",
            };
        }

        return lowerProblem is null
            ? AuditFolderInspection.ContinueInto(instanceId, newest, seq + 1, hash, Path.GetFileName(lower), tail)
            : AuditFolderInspection.Failed($"{newest} {contents} and the chain cannot continue from the file before it: {lowerProblem}");
    }

    internal static bool TryReadInstanceId(string path, out string instanceId)
    {
        instanceId = string.Empty;
        using var stream = OpenRead(path);
        if (stream.Length != _instanceIdFileLength)
        {
            return false;
        }

        var bytes = new byte[_instanceIdFileLength];
        stream.ReadExactly(bytes);
        if (bytes[^1] != (byte)'\n')
        {
            return false;
        }

        var text = Encoding.UTF8.GetString(bytes, 0, _instanceIdFileLength - 1);
        if (!Guid.TryParseExact(text, "D", out var guid)
            || !string.Equals(guid.ToString("D", CultureInfo.InvariantCulture), text, StringComparison.Ordinal))
        {
            return false;
        }

        instanceId = text;
        return true;
    }

    /// <summary>Creates <c>instance_id</c> with a new random UUID (AUD-6) and forces it to disk.</summary>
    internal static string CreateInstanceId(string folder)
    {
        var instanceId = Guid.NewGuid().ToString("D", CultureInfo.InvariantCulture);
        using (var stream = new FileStream(Path.Combine(folder, InstanceIdFileName), new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0,
        }))
        {
            stream.Write(Encoding.ASCII.GetBytes(instanceId + "\n"));
            stream.Flush(flushToDisk: true);
        }

        SyncDirectory(folder);
        return instanceId;
    }

    /// <summary>Creates an empty log file for a rotation (AUD-7); one that is already there is an error.</summary>
    internal static void CreateLogFile(string path)
    {
        using (new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.Read,
            BufferSize = 0,
        }))
        {
        }

        SyncDirectory(Path.GetDirectoryName(path)!);
    }

    /// <summary>
    /// The end of a log file, read backwards from the end in small pieces so that a large file is never read whole: how
    /// many bytes follow the last LF, and the last complete line.
    /// </summary>
    internal static LogTail ReadTail(string path)
    {
        using var stream = OpenRead(path);
        var length = stream.Length;
        if (length == 0)
        {
            return new LogTail(LastLineStatus.NoCompleteLine, 0, 0, []);
        }

        var chunk = new byte[_scanChunkBytes];
        var lastLf = FindLastLf(stream, length, chunk);
        if (lastLf < 0)
        {
            return new LogTail(
                length <= AuditWriter.MaxLineBytes ? LastLineStatus.NoCompleteLine : LastLineStatus.PartialTooLong,
                length,
                0,
                []);
        }

        var completeLength = lastLf + 1;
        var previousLf = FindLastLf(stream, lastLf, chunk);
        if (previousLf < 0 && lastLf > AuditWriter.MaxLineBytes)
        {
            return new LogTail(LastLineStatus.TooLong, length, completeLength, []);
        }

        var start = previousLf + 1;
        var line = new byte[lastLf - start];
        stream.Position = start;
        stream.ReadExactly(line);
        return new LogTail(LastLineStatus.Ok, length, completeLength, line);
    }

    /// <summary>
    /// AUD-12: copies the <paramref name="partialBytes"/> after the first <paramref name="completeLength"/> bytes of a
    /// log file to a new <c>.partial</c> file (<c>.partial.2</c>, <c>.partial.3</c> and on when that is taken), forces
    /// it to disk, then cuts the log file back to its whole lines and forces that to disk too. Returns the new file's
    /// name. A crash part way leaves the bytes in the log file, in the copy, or in both.
    /// </summary>
    internal static string MovePartial(string logPath, long completeLength, long partialBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(partialBytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(partialBytes, (long)AuditWriter.MaxLineBytes);
        var folder = Path.GetDirectoryName(logPath)!;
        using var log = new FileStream(logPath, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.ReadWrite,
            Share = FileShare.Read,
            BufferSize = 0,
        });
        if (log.Length != completeLength + partialBytes)
        {
            throw new IOException($"{logPath} changed while it was being recovered");
        }

        var partial = new byte[partialBytes];
        log.Position = completeLength;
        log.ReadExactly(partial);

        var partialPath = FreePartialPath(logPath);
        using (var copy = new FileStream(partialPath, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0,
        }))
        {
            copy.Write(partial);
            copy.Flush(flushToDisk: true);
        }

        // The copy is on disk, under its name, before the bytes leave the log file.
        SyncDirectory(folder);
        log.SetLength(completeLength);
        log.Flush(flushToDisk: true);
        return Path.GetFileName(partialPath);
    }

    /// <summary>
    /// OPS-2 "folder writable": creates <c>.write-check</c>, forces it to disk and deletes it, and throws if any step
    /// fails. An open log file can still be written after its folder becomes read-only, so a good write alone does not
    /// show this.
    /// </summary>
    internal static void CheckWritable(string folder)
    {
        var path = Path.Combine(folder, WriteCheckFileName);
        using (var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0,
        }))
        {
            stream.WriteByte(1);
            stream.Flush(flushToDisk: true);
        }

        File.Delete(path);
    }

    /// <summary>
    /// Best effort: forces the folder's entries to disk, so that a file created or cut in it survives a power loss along
    /// with its contents. Only Linux and macOS allow it; elsewhere, or when it fails, nothing happens.
    /// </summary>
    internal static void SyncDirectory(string folder)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
        {
            return;
        }

        try
        {
            _ = NativeMethods.TrySyncDirectory(folder);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or MarshalDirectiveException)
        {
            // Best effort, as above.
        }
    }

    // The two highest-numbered log files (AUD-7) and how many there are.
    private static (string? Newest, int NewestNumber, string? Lower, int Count) FindLogs(string folder)
    {
        string? newest = null;
        string? lower = null;
        var newestNumber = 0;
        var lowerNumber = 0;
        var count = 0;
        foreach (var path in Directory.EnumerateFiles(folder, _logPrefix + "*" + _logSuffix))
        {
            if (!TryParseLogFileName(Path.GetFileName(path), out var number))
            {
                continue;
            }

            count++;
            if (number > newestNumber)
            {
                (lower, lowerNumber) = (newest, newestNumber);
                (newest, newestNumber) = (path, number);
            }
            else if (number > lowerNumber)
            {
                (lower, lowerNumber) = (path, number);
            }
        }

        return (newest, newestNumber, lower, count);
    }

    // The position of the last LF before end, looking back at most one line and its LF; -1 when there is none.
    private static long FindLastLf(FileStream stream, long end, byte[] chunk)
    {
        var stop = Math.Max(0, end - _lineScanBytes);
        var scanEnd = end;
        while (scanEnd > stop)
        {
            var count = (int)Math.Min(chunk.Length, scanEnd - stop);
            var scanStart = scanEnd - count;
            stream.Position = scanStart;
            stream.ReadExactly(chunk, 0, count);
            var lf = chunk.AsSpan(0, count).LastIndexOf((byte)'\n');
            if (lf >= 0)
            {
                return scanStart + lf;
            }

            scanEnd = scanStart;
        }

        return -1;
    }

    private static string FreePartialPath(string logPath)
    {
        var path = logPath + PartialSuffix;
        for (var n = 2; Path.Exists(path); n++)
        {
            path = string.Create(CultureInfo.InvariantCulture, $"{logPath}{PartialSuffix}.{n}");
        }

        return path;
    }

    private static FileStream OpenRead(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.ReadWrite,
        BufferSize = 0,
    });

    private static string TooLongProblem(string logPath) => string.Create(
        CultureInfo.InvariantCulture,
        $"the last line of {logPath} is longer than {AuditWriter.MaxLineBytes} bytes");

    // Section 7.5: the line passes the section 7.3 checks, has a seq the chain can go on from and this instance's
    // instance_id. Null when it does; otherwise why not.
    private static string? CheckLastLine(string logPath, byte[] line, string instanceId, out long seq, out string hash)
    {
        seq = 0;
        hash = string.Empty;
        var status = EntryHash.CheckLine(line, out var error);
        if (status != AuditLineStatus.Ok)
        {
            var detail = status == AuditLineStatus.BadJson
                ? string.Create(CultureInfo.InvariantCulture, $"{status}, {error}")
                : string.Create(CultureInfo.InvariantCulture, $"{status}");
            return $"the last line of {logPath} is not a valid entry ({detail})";
        }

        if (!CanonicalJson.TryParse(line, out var document, out _))
        {
            return $"the last line of {logPath} is not a valid entry";
        }

        using (document)
        {
            var entry = document.RootElement;
            if (!entry.TryGetProperty(AuditFields.Seq, out var seqValue)
                || seqValue.ValueKind != JsonValueKind.Number
                || !seqValue.TryGetInt64(out seq)
                || seq < 0)
            {
                return $"the last entry of {logPath} has no valid seq";
            }

            if (seq >= JsonRules.MaxInteger)
            {
                return $"the last entry of {logPath} has the highest seq there can be";
            }

            if (!entry.TryGetProperty(AuditFields.InstanceId, out var entryInstance)
                || entryInstance.ValueKind != JsonValueKind.String
                || !string.Equals(entryInstance.GetString(), instanceId, StringComparison.Ordinal))
            {
                return $"the last entry of {logPath} does not have the instance_id in {InstanceIdFileName}";
            }

            // CheckLine has already found hash to be a string that matches the entry.
            hash = entry.GetProperty(AuditFields.Hash).GetString()!;
            return null;
        }
    }
}
