using System.Text.Json.Nodes;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>TEL-3: the gateway's console output, which is one JSON object per line and nothing else.</summary>
internal static class ConsoleLog
{
    /// <summary>
    /// Every line as a record; a line that is not a JSON object with the agreed fields fails the test.
    /// </summary>
    public static IReadOnlyList<JsonObject> Records(string output)
    {
        var records = new List<JsonObject>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            JsonNode? node;
            try
            {
                node = JsonNode.Parse(line);
            }
            catch (System.Text.Json.JsonException ex)
            {
                throw new Xunit.Sdk.XunitException($"a console line is not JSON ({ex.Message}): {line}");
            }

            var record = Assert.IsType<JsonObject>(node);
            foreach (var field in new[] { "ts", "level", "category", "message" })
            {
                Assert.True(record[field] is JsonValue, $"a console line has no {field}: {line}");
            }

            records.Add(record);
        }

        return records;
    }

    /// <summary>The one record with the event name <paramref name="eventName"/>.</summary>
    public static JsonObject Event(string output, string eventName) =>
        Assert.Single(Records(output), record => (string?)record["event"] == eventName);
}
