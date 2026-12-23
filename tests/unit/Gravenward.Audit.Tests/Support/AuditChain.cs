using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Tests.Support;

/// <summary>
/// A small chain check for tests, reading a log file line by line with <see cref="EntryHash.CheckLine"/>. The real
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

        var entries = new List<JsonObject>();
        var start = 0;
        while (start < bytes.Length)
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

    /// <summary>
    /// <see cref="ReadEntries"/>, and the file holds one whole chain (AUD-3 to AUD-6): <c>chain_start</c> at seq 0 with
    /// 64 zeros as prev_hash, then seq up by exactly 1 each line, each prev_hash the hash before it, one instance_id.
    /// </summary>
    public static IReadOnlyList<JsonObject> ReadChain(string path)
    {
        var entries = ReadEntries(path);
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

        return entries;
    }

    public static string Text(JsonObject entry, string name) => entry[name]!.GetValue<string>();

    public static long Number(JsonObject entry, string name) => entry[name]!.GetValue<long>();

    /// <summary>The entries' types, comma-separated.</summary>
    public static string Types(IEnumerable<JsonObject> entries) => Joined(entries.Select(entry => Text(entry, "type")));

    /// <summary>Comma-separated, for comparing a sequence in one assertion.</summary>
    public static string Joined(IEnumerable<string> values) => string.Join(",", values);
}
