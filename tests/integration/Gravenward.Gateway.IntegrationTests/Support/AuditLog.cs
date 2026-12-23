using System.Text.Json.Nodes;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// Reads a running gateway's audit folder as one chain (<c>AuditChain.ReadFolderChain</c>, which checks
/// every complete line and the links). Deny and completion entries are handed over without waiting, so a test waits for
/// the entries it looks for.
/// </summary>
internal static class AuditLog
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    public static IReadOnlyList<JsonObject> Read(string folder) => ReadFolderChain(folder, out _);

    /// <summary>The chain once <paramref name="done"/> holds for it, waiting up to 15 seconds.</summary>
    public static async Task<IReadOnlyList<JsonObject>> WaitUntilAsync(
        string folder, Func<IReadOnlyList<JsonObject>, bool> done, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (true)
        {
            var entries = Read(folder);
            if (done(entries))
            {
                return entries;
            }

            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException($"The audit log in {folder} did not reach the expected entries: {Types(entries)}");
            }

            await Task.Delay(20, cancellationToken);
        }
    }

    /// <summary>The request's entries in log order, once its decision entry and, when expected, its completion are in.</summary>
    public static async Task<IReadOnlyList<JsonObject>> ForRequestAsync(
        string folder, string requestId, bool completes, CancellationToken cancellationToken)
    {
        var expected = completes ? 2 : 1;
        var entries = await WaitUntilAsync(folder, all => OfRequest(all, requestId).Count >= expected, cancellationToken);
        return OfRequest(entries, requestId);
    }

    public static JsonObject Decision(IReadOnlyList<JsonObject> entries) => Assert.Single(entries, IsDecision);

    public static JsonObject Completion(IReadOnlyList<JsonObject> entries) => Assert.Single(entries, IsCompletion);

    public static bool IsDecision(JsonObject entry) => Text(entry, "type") == "decision";

    public static bool IsCompletion(JsonObject entry) => Text(entry, "type") == "completion";

    public static List<JsonObject> OfRequest(IEnumerable<JsonObject> entries, string requestId) =>
        [.. entries.Where(entry => entry.TryGetPropertyValue("request_id", out var id) && id?.GetValue<string>() == requestId)];

    /// <summary>The entry's member names, sorted and comma-separated.</summary>
    public static string Members(JsonObject entry) => Joined(entry.Select(member => member.Key).Order(StringComparer.Ordinal));

    /// <summary>A member's JSON as written, for comparing objects and arrays.</summary>
    public static string Json(JsonObject entry, string name) => entry[name]!.ToJsonString();
}
