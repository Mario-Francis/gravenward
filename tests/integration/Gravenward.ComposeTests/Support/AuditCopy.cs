using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Gravenward.ComposeTests.Support;

/// <summary>
/// A copy of the gateway's audit folder taken while it runs (section 7.5): the <c>instance_id</c> file and the
/// complete lines of every log file, in file order. A line still being written is left out. The chain itself is
/// checked after the suite, by <c>gravenward verify</c> on the folder of the stopped gateway.
/// </summary>
internal sealed partial class AuditCopy
{
    private AuditCopy(string instanceId, IReadOnlyList<JsonObject> entries, string text)
    {
        InstanceId = instanceId;
        Entries = entries;
        Text = text;
    }

    public string InstanceId { get; }

    public IReadOnlyList<JsonObject> Entries { get; }

    /// <summary>Every byte of every log file, as text, for the IDN-8 and AUD-11 checks.</summary>
    public string Text { get; }

    public static async Task<AuditCopy> TakeAsync(ComposeStack stack, CancellationToken cancellationToken)
    {
        using var temp = new TempFolder();
        var folder = await stack.CopyAuditFolderAsync(temp.Root, cancellationToken);
        var instanceId = (await File.ReadAllTextAsync(Path.Combine(folder, "instance_id"), cancellationToken)).Trim();
        var entries = new List<JsonObject>();
        var text = new StringBuilder();
        var logs = Directory.EnumerateFiles(folder)
            .Where(path => LogFileName().IsMatch(Path.GetFileName(path)))
            .Order(StringComparer.Ordinal);
        foreach (var log in logs)
        {
            var content = await File.ReadAllTextAsync(log, Encoding.UTF8, cancellationToken);
            text.Append(content);
            var complete = content.LastIndexOf('\n') + 1;
            foreach (var line in content[..complete].Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                entries.Add(Assert.IsType<JsonObject>(JsonNode.Parse(line)));
            }
        }

        return new AuditCopy(instanceId, entries, text.ToString());
    }

    /// <summary>The request's entries in log order.</summary>
    public IReadOnlyList<JsonObject> OfRequest(string requestId) =>
        [.. Entries.Where(entry => Value(entry, "request_id") == requestId)];

    public static string? Value(JsonObject entry, string name) =>
        entry.TryGetPropertyValue(name, out var value) && value is JsonValue text && text.TryGetValue<string>(out var s)
            ? s
            : null;

    /// <summary>The string items of an array member, comma-separated; empty when it is missing.</summary>
    public static string Items(JsonObject entry, string name) =>
        entry[name] is JsonArray items
            ? string.Join(",", items.Select(item => item?.GetValue<string>()))
            : string.Empty;

    [GeneratedRegex(@"\Aaudit-[0-9]{6}\.jsonl\z")]
    private static partial Regex LogFileName();
}
