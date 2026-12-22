using System.Text.Json;
using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests;

// Temporary probe: does Kestrel keep a Connection header that names another header?
public sealed class KestrelConnectionProbeTests
{
    [Fact]
    public async Task KestrelKeepsTheConnectionHeader()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        using var client = new HttpClient { BaseAddress = records.Address };
        var seen = new List<string>();
        foreach (var tokens in new[] { new[] { "X-Hop" }, new[] { "keep-alive", "X-Hop" }, new[] { "close", "X-Hop" } })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/records/echo/probe");
            foreach (var token in tokens)
            {
                request.Headers.Connection.Add(token);
            }

            request.Headers.Add("X-Hop", "secret");
            using var response = await client.SendAsync(request, cancellationToken);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            var headers = json.RootElement.GetProperty("headers");
            seen.Add(string.Join(",", tokens) + " => " + (headers.TryGetProperty("Connection", out var c) ? c.ToString() : "none"));
        }

        Assert.Fail("probe: " + string.Join(" ;; ", seen));
    }
}
