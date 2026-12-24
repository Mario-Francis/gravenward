using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

/// <summary>
/// The files in the audit folder: <c>instance_id</c> (AUD-6), <c>gravenward.lock</c> and <c>gravenward.owner</c>
/// (AUD-13, section 7.5) and the log files <c>audit-000001.jsonl</c> and on, numbered with six digits. A partly
/// written last line moved aside goes to the log file's name with <c>.partial</c> added (AUD-12), and
/// <c>.gravenward-write-check</c> is created and deleted to check that the folder is writable (section 7.6); neither
/// is a log file (<see cref="ListLogFiles"/>).
/// </summary>
public static class AuditFolder
{
    public const string InstanceIdFileName = "instance_id";
    public const string LockFileName = "gravenward.lock";
    public const string OwnerFileName = "gravenward.owner";
    public const string PartialSuffix = ".partial";
    public const string WriteCheckFileName = ".gravenward-write-check";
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
    /// True for a log file name, as <see cref="TryParseLogFileName"/> takes it, followed by <c>.partial</c>, or by
    /// <c>.partial.</c> and a number from 2 with no leading zero: the names <see cref="MovePartial"/> gives the copy of a
    /// partly written line (AUD-12). <paramref name="number"/> is the log file's number.
    /// </summary>
    public static bool TryParsePartialFileName(string fileName, out int number)
    {
        ArgumentNullException.ThrowIfNull(fileName);
        number = 0;
        var logNameLength = _logPrefix.Length + _logDigits + _logSuffix.Length;
        if (fileName.Length < logNameLength + PartialSuffix.Length
            || !TryParseLogFileName(fileName[..logNameLength], out var logNumber)
            || !fileName.AsSpan(logNameLength).StartsWith(PartialSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        var rest = fileName.AsSpan(logNameLength + PartialSuffix.Length);
        if (rest.Length > 0)
        {
            // ".2" and on: a dot, then digits with no leading zero.
            if (rest.Length < 2 || rest[0] != '.' || rest[1] == '0')
            {
                return false;
            }

            foreach (var c in rest[1..])
            {
                if (!char.IsAsciiDigit(c))
                {
                    return false;
                }
            }

            if (rest.Length == 2 && rest[1] == '1')
            {
                return false;
            }
        }

        number = logNumber;
        return true;
    }

    /// <summary>
    /// The full paths of the folder's log files, in number order, never by time (section 7.5). Only names that
    /// <see cref="TryParseLogFileName"/> accepts are log files, so <c>instance_id</c>, the lock, the owner record, a
    /// <c>.partial</c> copy and its <c>.partial.2</c> and on (AUD-12), <c>.gravenward-write-check</c> and any other
    /// name are never read as logs (section 7.6). The writer finds the highest-numbered file with it, and the verify tool
    /// lists a folder's files with it (VER-1).
    /// </summary>
    public static IReadOnlyList<string> ListLogFiles(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        var logs = new List<(int Number, string Path)>();
        foreach (var path in Directory.EnumerateFiles(folder))
        {
            if (TryParseLogFileName(Path.GetFileName(path), out var number))
            {
                logs.Add((number, path));
            }
        }

        logs.Sort(static (a, b) => a.Number.CompareTo(b.Number));
        return [.. logs.Select(static log => log.Path)];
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
        var hasInstanceId = FileExists(instancePath);
        var logs = ListLogFiles(folder);
        if (!hasInstanceId)
        {
            return logs.Count == 0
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
        var firstLog = Path.Combine(folder, LogFileName(FirstLogNumber));
        var firstLogIsEmpty = TryGetFileLength(firstLog, out var firstLogLength) && firstLogLength == 0;
        if (logs.Count == 0 || (logs.Count == 1 && firstLogIsEmpty))
        {
            return AuditFolderInspection.UnfinishedFirstStart(instanceId, firstLog);
        }

        // Section 7.5, missing pieces: an empty first log file beside other log files is not an unfinished first start.
        if (firstLogIsEmpty)
        {
            return AuditFolderInspection.Failed($"{firstLog} is empty but the folder has other audit log files");
        }

        var newest = logs[^1];
        _ = TryParseLogFileName(Path.GetFileName(newest), out var newestNumber);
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
                return AuditFolderInspection.Failed(PartialTooLongProblem(newest));
        }

        // No complete line: the file is empty, or holds only part of a line. The first log file alone is a first start
        // that stopped while writing chain_start: no entry was complete, so none can have been anchored (section 7.5,
        // and section 7.6 when only part of chain_start is there).
        if (logs.Count == 1 && newestNumber == FirstLogNumber)
        {
            return AuditFolderInspection.UnfinishedFirstStart(instanceId, newest, tail);
        }

        // Section 7.6, empty highest file: a rotation stopped before the new file's first entry was complete. The chain
        // goes on from the last entry of the file just before it, which is recovered first if it ends in part of a line
        // (AUD-12). Only that file can hold the entry file_rotated links to, so with it missing, empty or holding no
        // complete line the writer is not ready: an older file is never used in its place.
        var contents = tail.Length == 0 ? "is empty" : "holds no complete line";
        var previous = Path.Combine(folder, LogFileName(newestNumber - 1));
        if (!FileExists(previous))
        {
            return AuditFolderInspection.Failed(
                $"{newest} {contents} and the file before it, {previous}, is missing, so the chain cannot continue (section 7.6)");
        }

        var previousTail = ReadTail(previous);
        string? previousProblem;
        if (previousTail.Status == LastLineStatus.Ok)
        {
            // A changed last line is not a crash, whatever follows it (section 7.6).
            previousProblem = CheckLastLine(previous, previousTail.LastLine, instanceId, out seq, out hash);
        }
        else
        {
            seq = 0;
            hash = string.Empty;
            previousProblem = previousTail.Status switch
            {
                LastLineStatus.TooLong => TooLongProblem(previous),
                LastLineStatus.PartialTooLong => PartialTooLongProblem(previous),
                _ => previousTail.Length == 0 ? $"{previous} is empty" : $"{previous} holds no complete line",
            };
        }

        return previousProblem is null
            ? AuditFolderInspection.ContinueInto(instanceId, newest, seq + 1, hash, previous, previousTail, tail)
            : AuditFolderInspection.Failed($"{newest} {contents} and the chain cannot continue from the file before it: {previousProblem}");
    }

    /// <summary>
    /// Whether a file is at the path: false only when it, or a folder on its path, does not exist, or a folder is there
    /// in its place. Any other error, such as a share that cannot be reached or a folder that cannot be searched, is
    /// thrown rather than read as a missing file, as <see cref="File.Exists"/> would, so that a start that cannot read
    /// the folder is tried again rather than taken for missing pieces (section 7.5).
    /// </summary>
    internal static bool FileExists(string path) => TryGetFileLength(path, out _);

    /// <summary>
    /// The length of the file at the path, or false when it is missing, as <see cref="FileExists"/> says. Other errors
    /// are thrown.
    /// </summary>
    internal static bool TryGetFileLength(string path, out long length)
    {
        try
        {
            // Unlike FileInfo.Exists, Length throws the error that kept the file from being read; a missing file, or a
            // folder in its place, throws FileNotFoundException.
            length = new FileInfo(path).Length;
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// Reads an <c>instance_id</c> file: a lowercase UUID followed by LF, and nothing else. The file is opened for
    /// reading only and may be open elsewhere, as the verify tool needs (VER-5). A missing file throws.
    /// </summary>
    public static bool TryReadInstanceId(string path, out string instanceId)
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

    /// <summary>
    /// Creates <c>instance_id</c> with a new random UUID (AUD-6) and forces it, and then the folder, to disk.
    /// <paramref name="syncFolder"/> forces the folder to disk; null uses <see cref="SyncDirectory"/>.
    /// </summary>
    internal static string CreateInstanceId(string folder, Action<string>? syncFolder = null)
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

        SyncFolder(folder, syncFolder);
        return instanceId;
    }

    /// <summary>
    /// Creates an empty log file, the first one (section 7.5) or the next one at a rotation (AUD-7), and forces the folder
    /// to disk, so that the file is there after a power loss before any entry is written to it. One that is already there
    /// is an error. <paramref name="syncFolder"/> is as for <see cref="CreateInstanceId"/>.
    /// </summary>
    internal static void CreateLogFile(string path, Action<string>? syncFolder = null)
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

        SyncFolder(Path.GetDirectoryName(path)!, syncFolder);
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
    /// name. A crash part way leaves the bytes in the log file, in the copy, or in both. <paramref name="syncFolder"/> is
    /// as for <see cref="CreateInstanceId"/>.
    /// </summary>
    internal static string MovePartial(string logPath, long completeLength, long partialBytes, Action<string>? syncFolder = null)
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
        SyncFolder(folder, syncFolder);
        log.SetLength(completeLength);
        log.Flush(flushToDisk: true);
        return Path.GetFileName(partialPath);
    }

    /// <summary>
    /// OPS-2 "folder writable" (section 7.6): creates <c>.gravenward-write-check</c>, forces it to disk and deletes it,
    /// and throws if any step fails. An open log file can still be written after its folder becomes read-only, so a good
    /// write alone does not show this.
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
    /// with its contents. Only on Linux, and only where <see cref="CanSyncDirectory"/>; elsewhere nothing happens. Null
    /// when it worked or was skipped; otherwise why it failed, which names no file contents.
    /// </summary>
    internal static string? SyncDirectory(string folder)
    {
        if (!CanSyncDirectory)
        {
            return null;
        }

        try
        {
            return NativeMethods.SyncDirectory(folder);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or MarshalDirectiveException)
        {
            return ex.GetType().Name;
        }
    }

    /// <summary>Whether <see cref="SyncDirectory"/> syncs on this system: Linux on x64, x86, Arm64 or Arm.</summary>
    internal static bool CanSyncDirectory => NativeMethods.CanSyncDirectory;

    private static void SyncFolder(string folder, Action<string>? syncFolder)
    {
        if (syncFolder is not null)
        {
            syncFolder(folder);
        }
        else
        {
            _ = SyncDirectory(folder);
        }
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

    private static string PartialTooLongProblem(string logPath) => string.Create(
        CultureInfo.InvariantCulture,
        $"more than {AuditWriter.MaxLineBytes} bytes follow the last LF of {logPath}, too many for a partly written line (AUD-12)");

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
