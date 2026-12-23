using System.Globalization;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Writing;

/// <summary>
/// The files in the audit folder: <c>instance_id</c> (AUD-6), <c>gravenward.lock</c> (AUD-13) and the log files
/// <c>audit-000001.jsonl</c> and on, numbered with six digits.
/// </summary>
public static class AuditFolder
{
    public const string InstanceIdFileName = "instance_id";
    public const string LockFileName = "gravenward.lock";
    public const int FirstLogNumber = 1;
    public const int LastLogNumber = 999_999;

    private const string _logPrefix = "audit-";
    private const string _logSuffix = ".jsonl";
    private const int _logDigits = 6;

    // A lowercase UUID in "D" form and LF.
    private const int _instanceIdFileLength = 37;

    private const int _scanChunkBytes = 4096;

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

    /// <summary>The log file with the highest number, or null when there is none, and how many log files there are.</summary>
    internal static string? FindNewestLog(string folder, out int logCount)
    {
        string? newest = null;
        var newestNumber = 0;
        logCount = 0;
        foreach (var path in Directory.EnumerateFiles(folder, _logPrefix + "*" + _logSuffix))
        {
            if (!TryParseLogFileName(Path.GetFileName(path), out var number))
            {
                continue;
            }

            logCount++;
            if (number > newestNumber)
            {
                newest = path;
                newestNumber = number;
            }
        }

        return newest;
    }

    /// <summary>
    /// Reads what a start needs, after the lock is held: nothing there yet, a first start to finish, the chain to
    /// continue, or why the folder cannot be used. A new chain is never started over log files that are already there
    /// (section 7.5).
    /// </summary>
    internal static AuditFolderInspection Inspect(string folder)
    {
        var instancePath = Path.Combine(folder, InstanceIdFileName);
        var hasInstanceId = File.Exists(instancePath);
        var newestLog = FindNewestLog(folder, out var logCount);
        if (!hasInstanceId)
        {
            return newestLog is null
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
        if (newestLog is null || (logCount == 1 && firstLogIsEmpty))
        {
            return AuditFolderInspection.UnfinishedFirstStart(instanceId, firstLog.FullName);
        }

        // Section 7.5, missing pieces: an empty first log file beside other log files is not an unfinished first start.
        if (firstLogIsEmpty)
        {
            return AuditFolderInspection.Failed($"{firstLog.FullName} is empty but the folder has other audit log files");
        }

        return InspectLastLine(newestLog, instanceId);
    }

    internal static bool TryReadInstanceId(string path, out string instanceId)
    {
        instanceId = string.Empty;
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 0,
        });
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
        using var stream = new FileStream(Path.Combine(folder, InstanceIdFileName), new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0,
        });
        stream.Write(Encoding.ASCII.GetBytes(instanceId + "\n"));
        stream.Flush(flushToDisk: true);
        return instanceId;
    }

    /// <summary>
    /// The last line of a file, without its LF, found by reading backwards from the end in small pieces so that a large
    /// file is never read whole.
    /// </summary>
    internal static LastLineStatus ReadLastLine(string path, out byte[] line)
    {
        line = [];
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 0,
        });
        var length = stream.Length;
        if (length == 0)
        {
            return LastLineStatus.EmptyFile;
        }

        var lastByte = new byte[1];
        stream.Position = length - 1;
        stream.ReadExactly(lastByte);
        if (lastByte[0] != (byte)'\n')
        {
            return LastLineStatus.Unterminated;
        }

        var end = length - 1;
        var start = 0L;
        var chunk = new byte[_scanChunkBytes];
        var scanEnd = end;
        while (scanEnd > 0)
        {
            var count = (int)Math.Min(chunk.Length, scanEnd);
            var scanStart = scanEnd - count;
            stream.Position = scanStart;
            stream.ReadExactly(chunk, 0, count);
            var lf = chunk.AsSpan(0, count).LastIndexOf((byte)'\n');
            if (lf >= 0)
            {
                start = scanStart + lf + 1;
                break;
            }

            if (end - scanStart > AuditWriter.MaxLineBytes)
            {
                return LastLineStatus.TooLong;
            }

            scanEnd = scanStart;
        }

        if (end - start > AuditWriter.MaxLineBytes)
        {
            return LastLineStatus.TooLong;
        }

        line = new byte[end - start];
        stream.Position = start;
        stream.ReadExactly(line);
        return LastLineStatus.Ok;
    }

    private static AuditFolderInspection InspectLastLine(string logPath, string instanceId)
    {
        var lastLine = ReadLastLine(logPath, out var line);
        switch (lastLine)
        {
            case LastLineStatus.EmptyFile:
                return AuditFolderInspection.Failed($"{logPath} is empty");
            case LastLineStatus.Unterminated:
                return AuditFolderInspection.Failed($"the last line of {logPath} has no LF: it was only partly written");
            case LastLineStatus.TooLong:
                return AuditFolderInspection.Failed(string.Create(
                    CultureInfo.InvariantCulture,
                    $"the last line of {logPath} is longer than {AuditWriter.MaxLineBytes} bytes"));
        }

        var status = EntryHash.CheckLine(line, out var error);
        if (status != AuditLineStatus.Ok)
        {
            var detail = status == AuditLineStatus.BadJson
                ? string.Create(CultureInfo.InvariantCulture, $"{status}, {error}")
                : string.Create(CultureInfo.InvariantCulture, $"{status}");
            return AuditFolderInspection.Failed($"the last line of {logPath} is not a valid entry ({detail})");
        }

        if (!CanonicalJson.TryParse(line, out var document, out _))
        {
            return AuditFolderInspection.Failed($"the last line of {logPath} is not a valid entry");
        }

        using (document)
        {
            var entry = document.RootElement;
            if (!entry.TryGetProperty(AuditFields.Seq, out var seqValue)
                || seqValue.ValueKind != JsonValueKind.Number
                || !seqValue.TryGetInt64(out var seq)
                || seq < 0)
            {
                return AuditFolderInspection.Failed($"the last entry of {logPath} has no valid seq");
            }

            if (seq >= JsonRules.MaxInteger)
            {
                return AuditFolderInspection.Failed($"the last entry of {logPath} has the highest seq there can be");
            }

            if (!entry.TryGetProperty(AuditFields.InstanceId, out var entryInstance)
                || entryInstance.ValueKind != JsonValueKind.String
                || !string.Equals(entryInstance.GetString(), instanceId, StringComparison.Ordinal))
            {
                return AuditFolderInspection.Failed(
                    $"the last entry of {logPath} does not have the instance_id in {InstanceIdFileName}");
            }

            // CheckLine has already found hash to be a string that matches the entry.
            var hash = entry.GetProperty(AuditFields.Hash).GetString()!;
            return AuditFolderInspection.Continue(instanceId, logPath, seq + 1, hash);
        }
    }
}
