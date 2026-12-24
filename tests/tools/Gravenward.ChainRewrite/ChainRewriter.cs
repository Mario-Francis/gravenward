using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Writing;

namespace Gravenward.ChainRewrite;

/// <summary>The last seq rewritten, how many entries were, and in how many files.</summary>
internal sealed record RewriteResult(long LastSeq, long Entries, int Files);

/// <summary>Rewrites a chain from one entry to its end with every hash recomputed (TST-5, section 10.1).</summary>
internal static class ChainRewriter
{
    private const byte _lf = (byte)'\n';
    private const string _temporarySuffix = ".rewrite";

    /// <summary>
    /// Sets <paramref name="member"/> of the entry at <paramref name="seq"/> to <paramref name="value"/> and rehashes
    /// it and every entry after it, in number order of the folder's log files. Each later entry's <c>prev_hash</c>
    /// names the new hash before it, a <c>file_rotated</c> entry's <c>old_last_hash</c> too (section 7.6), and an
    /// <c>anchor_emitted</c> entry that names a rewritten entry gets its new hash as <c>anchor_hash</c>; when
    /// <paramref name="member"/> is <c>ts</c>, one that names the changed entry also gets the new value as
    /// <c>anchor_ts</c> (ANC-4).
    /// Lines before the entry stay as they are, and so do bytes after the last LF of a file. Every line rewritten
    /// must pass the section 7.3 checks first.
    /// </summary>
    /// <exception cref="InvalidDataException">No entry has the seq, or a line cannot be read as an entry.</exception>
    public static RewriteResult Rewrite(string folder, long seq, string member, JsonNode value)
    {
        var files = AuditFolder.ListLogFiles(folder);
        if (files.Count == 0)
        {
            throw new InvalidDataException($"{folder} holds no audit log files");
        }

        // Null until the entry at seq is rewritten; then the new hash of the entry last written.
        string? previousHash = null;
        var newHashes = new Dictionary<long, string>();
        (long Seq, JsonNode Value)? newTs = string.Equals(member, AuditFields.Timestamp, StringComparison.Ordinal)
            ? (seq, value)
            : null;
        long entries = 0;
        long lastSeq = -1;
        var filesChanged = 0;
        foreach (var path in files)
        {
            var bytes = File.ReadAllBytes(path);
            using var output = new MemoryStream(bytes.Length);
            var changed = false;
            var start = 0;
            long lineNumber = 0;
            while (start < bytes.Length)
            {
                var lf = Array.IndexOf(bytes, _lf, start);
                if (lf < 0)
                {
                    output.Write(bytes.AsSpan(start));
                    break;
                }

                lineNumber++;
                var line = bytes.AsSpan(start, lf - start);
                start = lf + 1;
                if (previousHash is null && ReadSeq(line, path, lineNumber) != seq)
                {
                    output.Write(line);
                    output.WriteByte(_lf);
                    continue;
                }

                var entry = ReadEntry(line, path, lineNumber, out var entrySeq);
                if (previousHash is null)
                {
                    Change(entry, member, value, path, lineNumber);
                }
                else
                {
                    Relink(entry, previousHash, newHashes, newTs);
                }

                output.Write(EntryHash.WriteLine(entry, out var hash));
                output.WriteByte(_lf);
                previousHash = hash;
                newHashes[entrySeq] = hash;
                lastSeq = entrySeq;
                entries++;
                changed = true;
            }

            if (changed)
            {
                Replace(path, output);
                filesChanged++;
            }
        }

        if (previousHash is null)
        {
            throw new InvalidDataException(string.Create(CultureInfo.InvariantCulture, $"no entry has seq {seq}"));
        }

        return new RewriteResult(lastSeq, entries, filesChanged);
    }

    private static void Change(JsonObject entry, string member, JsonNode value, string path, long lineNumber)
    {
        if (entry.TryGetPropertyValue(member, out var old) && JsonNode.DeepEquals(old, value))
        {
            throw new InvalidDataException($"{Where(path, lineNumber)} already holds that value for {member}");
        }

        entry[member] = value.DeepClone();
    }

    // newTs: the seq of the changed entry and its new ts, when the change was to ts.
    private static void Relink(
        JsonObject entry,
        string previousHash,
        Dictionary<long, string> newHashes,
        (long Seq, JsonNode Value)? newTs)
    {
        entry[AuditFields.PrevHash] = previousHash;
        var type = entry[AuditFields.Type] is JsonValue typeValue && typeValue.TryGetValue<string>(out var text)
            ? text
            : null;
        if (string.Equals(type, AuditFields.FileRotated, StringComparison.Ordinal))
        {
            entry[AuditFields.OldLastHash] = previousHash;
        }
        else if (string.Equals(type, AuditFields.AnchorEmitted, StringComparison.Ordinal)
            && entry[AuditFields.AnchorSeq] is JsonValue anchorSeq
            && anchorSeq.TryGetValue<long>(out var anchored)
            && newHashes.TryGetValue(anchored, out var anchorHash))
        {
            entry[AuditFields.AnchorHash] = anchorHash;
            if (newTs is { } ts && ts.Seq == anchored)
            {
                entry[AuditFields.AnchorTs] = ts.Value.DeepClone();
            }
        }
    }

    // The entry without its hash, from a line that passes every section 7.3 check.
    private static JsonObject ReadEntry(ReadOnlySpan<byte> line, string path, long lineNumber, out long seq)
    {
        var status = EntryHash.CheckLine(line, out var error);
        if (status != AuditLineStatus.Ok)
        {
            throw new InvalidDataException(string.Create(
                CultureInfo.InvariantCulture,
                $"{Where(path, lineNumber)} does not check out ({status}, {error}): only a valid chain is rewritten"));
        }

        var entry = JsonNode.Parse(line)!.AsObject();
        entry.Remove(AuditFields.Hash);
        seq = ReadSeq(line, path, lineNumber);
        return entry;
    }

    private static long ReadSeq(ReadOnlySpan<byte> line, string path, long lineNumber)
    {
        if (CanonicalJson.TryParse(line, out var document, out _))
        {
            using (document)
            {
                var root = document.RootElement;
                if (root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty(AuditFields.Seq, out var member)
                    && member.ValueKind == JsonValueKind.Number
                    && member.TryGetInt64(out var seq))
                {
                    return seq;
                }
            }
        }

        throw new InvalidDataException($"{Where(path, lineNumber)} is not an entry with a seq");
    }

    // Written next to the file and moved over it, so that a failed write leaves the file as it was.
    private static void Replace(string path, MemoryStream content)
    {
        var temporary = path + _temporarySuffix;
        using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
        {
            content.WriteTo(stream);
            stream.Flush(flushToDisk: true);
        }

        File.Move(temporary, path, overwrite: true);
    }

    private static string Where(string path, long lineNumber) =>
        string.Create(CultureInfo.InvariantCulture, $"{Path.GetFileName(path)} line {lineNumber}");
}
