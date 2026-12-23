using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Writing;

namespace Gravenward.Cli.Tests.Verify;

/// <summary>
/// Builds audit log files as the writer writes them (sections 7.3, 7.6), line by line with
/// <see cref="EntryHash.WriteLine"/>, so that a test can change the lines before <see cref="WriteTo"/> writes them.
/// Each entry is 1 ms after the one before.
/// </summary>
internal sealed class TestChain
{
    public const string InstanceId = "3f2b9c1e-7a4d-4e8b-9c0f-5d6e7a8b9c0d";
    public const string OtherInstanceId = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    public const string PolicyHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    private readonly string _instanceId;
    private readonly List<TestFile> _files = [];
    private readonly List<TestEntry> _entries = [];
    private string _prevHash = EntryHash.ZeroHash;
    private long _seq;
    private DateTimeOffset _time = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

    public TestChain(string instanceId = InstanceId, int firstFile = AuditFolder.FirstLogNumber)
    {
        _instanceId = instanceId;
        _files.Add(new TestFile(AuditFolder.LogFileName(firstFile)));
    }

    public IReadOnlyList<TestFile> Files => _files;

    public IReadOnlyList<TestEntry> Entries => _entries;

    public TestFile FileNamed(string name) => _files.Single(file => file.Name == name);

    /// <summary>chain_start at seq 0, then gateway_start (AUD-5).</summary>
    public TestChain Start()
    {
        Add("chain_start");
        Add("gateway_start", new JsonObject
        {
            ["version"] = "1.2.3-test",
            ["commit"] = "0123456789ab",
            ["build_date"] = "2026-12-01T10:00:00Z",
            ["policy_hash"] = PolicyHash,
        });
        return this;
    }

    /// <summary>Deny decision entries, each with its own request ID.</summary>
    public TestChain Decisions(int count)
    {
        for (var i = 0; i < count; i++)
        {
            Decision("deny");
        }

        return this;
    }

    public TestEntry Decision(string decision) => Add("decision", new JsonObject
    {
        ["request_id"] = string.Create(CultureInfo.InvariantCulture, $"req-{_seq}"),
        ["route_id"] = "records",
        ["method"] = "GET",
        ["path"] = "/api/records/1",
        ["decision"] = decision,
        ["reason"] = decision == "allow" ? "allowed" : "no_matching_rule",
        ["policy_hash"] = PolicyHash,
    });

    /// <summary>Starts the next log file with file_rotated, as a rotation does (AUD-7).</summary>
    public TestEntry Rotate(DateTimeOffset? ts = null)
    {
        var oldFile = _files[^1].Name;
        _ = AuditFolder.TryParseLogFileName(oldFile, out var number);
        _files.Add(new TestFile(AuditFolder.LogFileName(number + 1)));
        return Add("file_rotated", new JsonObject { ["old_file"] = oldFile, ["old_last_hash"] = _prevHash }, ts);
    }

    /// <summary>Adds an entry of <paramref name="type"/> with <paramref name="fields"/> to the current file.</summary>
    public TestEntry Add(string type, JsonObject? fields = null, DateTimeOffset? ts = null)
    {
        var entry = fields?.DeepClone().AsObject() ?? new JsonObject();
        _time = ts ?? _time.AddMilliseconds(1);
        entry["type"] = type;
        entry["v"] = 1;
        entry["seq"] = _seq;
        entry["ts"] = _time.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);
        entry["instance_id"] = _instanceId;
        entry["prev_hash"] = _prevHash;
        var line = Encoding.UTF8.GetString(EntryHash.WriteLine(entry, out var hash));
        var file = _files[^1];
        var added = new TestEntry(_seq, hash, file.Name, file.Lines.Count + 1);
        file.Lines.Add(line);
        _entries.Add(added);
        _prevHash = hash;
        _seq++;
        return added;
    }

    /// <summary>The line with <paramref name="change"/> made to its entry and its hash computed again.</summary>
    public static string Rewrite(string line, Action<JsonObject> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        var entry = JsonNode.Parse(line)!.AsObject();
        entry.Remove("hash");
        change(entry);
        return Encoding.UTF8.GetString(EntryHash.WriteLine(entry, out _));
    }

    /// <summary>Writes each file, every line ended by LF, and the folder's instance_id file.</summary>
    public void WriteTo(string folder, bool withInstanceId = true)
    {
        foreach (var file in _files)
        {
            file.WriteTo(folder);
        }

        if (withInstanceId)
        {
            File.WriteAllText(Path.Combine(folder, AuditFolder.InstanceIdFileName), _instanceId + "\n");
        }
    }
}

internal sealed class TestFile(string name)
{
    public string Name { get; } = name;

    public List<string> Lines { get; } = [];

    public string PathIn(string folder) => Path.Combine(folder, Name);

    public void WriteTo(string folder) =>
        File.WriteAllBytes(PathIn(folder), Encoding.UTF8.GetBytes(string.Concat(Lines.Select(line => line + "\n"))));
}

/// <summary>An entry as added: its seq and hash, and the file and 1-based line it went to.</summary>
internal sealed record TestEntry(long Seq, string Hash, string File, int Line);
