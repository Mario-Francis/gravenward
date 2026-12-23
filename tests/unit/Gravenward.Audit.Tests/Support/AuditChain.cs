using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Support;

/// <summary>
/// A small chain check for tests, reading log files line by line with <see cref="EntryHash.CheckLine"/>. The real
/// verifier is T14.
/// </summary>
internal static class AuditChain
{
    /// <summary>Every line ends with LF and is a valid entry (section 7.3); the entries in file order.</summary>
    public static IReadOnlyList<JsonObject> ReadEntries(string path)
    {
        var bytes = File.ReadAllBytes(path);
        Assert.True(bytes.Length > 0, $"{path} is empty");
        Assert.True(bytes[^1] == (byte)'\n', $"{path} does not end with LF");
        return ReadLines(path, bytes, bytes.Length);
    }

    /// <summary>
    /// <see cref="ReadEntries"/> for a file that may end in part of a line (AUD-12): the bytes after the last LF, which
    /// may be none, are returned in <paramref name="partial"/>.
    /// </summary>
    public static IReadOnlyList<JsonObject> ReadEntries(string path, out byte[] partial)
    {
        var bytes = File.ReadAllBytes(path);
        var complete = Array.LastIndexOf(bytes, (byte)'\n') + 1;
        partial = bytes[complete..];
        return ReadLines(path, bytes, complete);
    }

    /// <summary>
    /// <see cref="ReadEntries"/>, and the file holds one whole chain (AUD-3 to AUD-6): <c>chain_start</c> at seq 0 with
    /// 64 zeros as prev_hash, then seq up by exactly 1 each line, each prev_hash the hash before it, one instance_id.
    /// </summary>
    public static IReadOnlyList<JsonObject> ReadChain(string path)
    {
        var entries = ReadEntries(path);
        CheckChain(entries);
        return entries;
    }

    /// <summary>
    /// The log files of a folder in number order as one whole chain, as <see cref="ReadChain"/> checks it, where each file
    /// after the first begins with <c>file_rotated</c> naming the file before and its last hash (AUD-7). Every file ends
    /// with LF.
    /// </summary>
    public static IReadOnlyList<JsonObject> ReadFolderChain(string folder)
    {
        var entries = ReadFolderChain(folder, out var partial);
        Assert.True(partial.Length == 0, $"the last log file in {folder} ends in {partial.Length} bytes of a partly written line");
        return entries;
    }

    /// <summary>
    /// <see cref="ReadFolderChain(string)"/> as a crash may leave it: the last file may end in part of a line, and may
    /// hold no complete entry at all when the crash came just after a rotation.
    /// </summary>
    public static IReadOnlyList<JsonObject> ReadFolderChain(string folder, out byte[] partial)
    {
        var logs = LogFiles(folder);
        Assert.True(logs.Count > 0, $"{folder} has no log file");
        var all = new List<JsonObject>();
        partial = [];
        string? previous = null;
        foreach (var path in logs)
        {
            var last = path == logs[^1];
            var entries = last ? ReadEntries(path, out partial) : ReadEntries(path);
            if (last && entries.Count == 0 && previous is not null)
            {
                break;
            }

            Assert.True(entries.Count > 0, $"{path} holds no complete entry");
            if (previous is not null)
            {
                var first = entries[0];
                Assert.Equal("file_rotated", Text(first, "type"));
                Assert.Equal(Path.GetFileName(previous), Text(first, "old_file"));
                Assert.Equal(Text(all[^1], "hash"), Text(first, "old_last_hash"));
            }

            all.AddRange(entries);
            previous = path;
        }

        CheckChain(all);
        return all;
    }

    /// <summary>The paths of the folder's log files, in number order.</summary>
    public static IReadOnlyList<string> LogFiles(string folder)
    {
        var logs = new SortedDictionary<int, string>();
        foreach (var path in Directory.GetFiles(folder))
        {
            if (AuditFolder.TryParseLogFileName(Path.GetFileName(path), out var number))
            {
                logs.Add(number, path);
            }
        }

        return [.. logs.Values];
    }

    public static string Text(JsonObject entry, string name) => entry[name]!.GetValue<string>();

    public static long Number(JsonObject entry, string name) => entry[name]!.GetValue<long>();

    /// <summary>The entries' types, comma-separated.</summary>
    public static string Types(IEnumerable<JsonObject> entries) => Joined(entries.Select(entry => Text(entry, "type")));

    /// <summary>Comma-separated, for comparing a sequence in one assertion.</summary>
    public static string Joined(IEnumerable<string> values) => string.Join(",", values);

    private static List<JsonObject> ReadLines(string path, byte[] bytes, int end)
    {
        var entries = new List<JsonObject>();
        var start = 0;
        while (start < end)
        {
            var lf = Array.IndexOf(bytes, (byte)'\n', start);
            var line = bytes.AsSpan(start, lf - start);
            var status = EntryHash.CheckLine(line, out var error);
            Assert.True(status == AuditLineStatus.Ok, $"line {entries.Count + 1} of {path}: {status} {error}");
            entries.Add(JsonNode.Parse(line)!.AsObject());
            start = lf + 1;
        }

        return entries;
    }

    private static void CheckChain(IReadOnlyList<JsonObject> entries)
    {
        Assert.Equal("chain_start", Text(entries[0], "type"));
        var instanceId = Text(entries[0], "instance_id");
        var prevHash = EntryHash.ZeroHash;
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            Assert.Equal(1L, Number(entry, "v"));
            Assert.Equal((long)i, Number(entry, "seq"));
            Assert.Equal(instanceId, Text(entry, "instance_id"));
            Assert.Equal(prevHash, Text(entry, "prev_hash"));
            prevHash = Text(entry, "hash");
        }
    }
}
