using System.Globalization;
using System.Text;

namespace Gravenward.Audit.Writing;

// AUD-13, section 7.5: gravenward.owner, the owner record. Operating-system locks may not reach across hosts on an
// SMB share, so the writer also keeps this record: its boot ID and a counter that goes up at every heartbeat. It is
// one line of fixed length in ASCII,
//
//   gravenward-owner v1 boot_id=<lowercase UUID> counter=<19 digits>
//
// and LF. The length never changes, so a write in place never leaves a longer tail behind, and a size that an SMB
// client has cached stays right. Whether a record has changed is decided by its raw bytes, never by parsing it: a
// record cut by a write that another host was making, or any other bytes, is another owner's record, unchanged only
// while its bytes stay the same. The file is opened only for each read or write and shared with every other open, so
// no open handle on the share keeps another host out.
internal static class AuditOwnerRecord
{
    private const string _prefix = "gravenward-owner v1 boot_id=";
    private const string _counterLabel = " counter=";
    private const int _uuidLength = 36;
    private const int _counterDigits = 19;

    // A record is never longer; a longer file is read this far and one byte more, so that it never equals a
    // record.
    private const int _maxReadBytes = 4096;

    /// <summary>
    /// The length of a record in bytes: the prefix's 28, the UUID's 36, the label's 9, the 19 digits and LF.
    /// </summary>
    public const int Length = 28 + _uuidLength + 9 + _counterDigits + 1;

    /// <summary>The record of <paramref name="bootId"/> at <paramref name="counter"/>, as it is written.</summary>
    public static byte[] Format(Guid bootId, long counter)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(counter);
        var text = string.Create(
            CultureInfo.InvariantCulture,
            $"{_prefix}{bootId:D}{_counterLabel}{counter:D19}\n");
        return Encoding.ASCII.GetBytes(text);
    }

    /// <summary>
    /// Reads a record as <see cref="Format"/> writes it: exactly that length, a lowercase UUID and 19 digits. Anything
    /// else is not a record.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<byte> bytes, out Guid bootId, out long counter)
    {
        bootId = Guid.Empty;
        counter = 0;
        if (bytes.Length != Length || bytes[^1] != (byte)'\n')
        {
            return false;
        }

        foreach (var b in bytes[..^1])
        {
            // Printable ASCII only, so that the text below is the bytes.
            if (b is < 0x20 or > 0x7E)
            {
                return false;
            }
        }

        var text = Encoding.ASCII.GetString(bytes[..^1]).AsSpan();
        var uuid = text.Slice(_prefix.Length, _uuidLength);
        var label = text.Slice(_prefix.Length + _uuidLength, _counterLabel.Length);
        if (!text.StartsWith(_prefix, StringComparison.Ordinal)
            || !label.SequenceEqual(_counterLabel)
            || !Guid.TryParseExact(uuid, "D", out var parsed)
            || !uuid.SequenceEqual(parsed.ToString("D", CultureInfo.InvariantCulture)))
        {
            return false;
        }

        var digits = text[(_prefix.Length + _uuidLength + _counterLabel.Length)..];
        foreach (var c in digits)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
        {
            return false;
        }

        bootId = parsed;
        counter = value;
        return true;
    }

    /// <summary>
    /// The file's bytes, read as they are (at most a little more than a record), or null when there is no file. Any
    /// other failure throws.
    /// </summary>
    public static byte[]? Read(string path)
    {
        try
        {
            // Opened for writing too, though only read: on Linux .NET takes a shared flock on a file opened only for
            // reading, which a cifs mount sends to the server as a byte-range lock, and that would refuse the holder's
            // heartbeat from another host while the read lasts. With write access .NET takes no lock on SMB, CIFS or
            // NFS (and an advisory shared one elsewhere, which a write in place ignores).
            using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.ReadWrite,
                Share = FileShare.ReadWrite | FileShare.Delete,
                BufferSize = 0,
            });
            var buffer = new byte[_maxReadBytes + 1];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = stream.Read(buffer.AsSpan(total));
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            return buffer.AsSpan(0, total).ToArray();
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// Creates the file with <paramref name="record"/>, forces it to disk and then the folder, as the writer does for
    /// the files it creates. False when the file is already there: only one creator can succeed, on an SMB share too,
    /// where the server creates the file or refuses. Any other failure throws. Outside Windows the file is created
    /// with mode 0600, as the lock file is (less the umask); on a cifs mount the mount's file_mode applies instead.
    /// </summary>
    public static bool TryCreate(string folder, string path, byte[] record, Action<string> syncFolder)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(syncFolder);
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.ReadWrite | FileShare.Delete,
            BufferSize = 0,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var created = false;
        try
        {
            using var stream = new FileStream(path, options);
            created = true;
            stream.Write(record);
            stream.Flush(flushToDisk: true);
        }
        catch (IOException) when (!created && File.Exists(path))
        {
            return false;
        }

        syncFolder(folder);
        return true;
    }

    /// <summary>
    /// Writes <paramref name="record"/> over the file in place and forces it to disk. A file that is not there throws
    /// <see cref="FileNotFoundException"/>: it is never created here.
    /// </summary>
    public static void Write(string path, byte[] record)
    {
        ArgumentNullException.ThrowIfNull(record);
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Write,
            Share = FileShare.ReadWrite | FileShare.Delete,
            BufferSize = 0,
        });
        stream.Write(record);

        // Always, rather than after comparing the length: an SMB client may answer the length from a size it has
        // cached, and the call costs one request.
        stream.SetLength(record.Length);
        stream.Flush(flushToDisk: true);
    }
}
