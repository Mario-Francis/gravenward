using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests;

// Temporary probe: does Kestrel keep a Connection header that names another header?
public sealed class KestrelConnectionProbeTests
{
    [Fact]
    public async Task KestrelKeepsTheConnectionHeader()
    {
        await using var records = await LegacyRecordsServer.StartAsync(TestContext.Current.CancellationToken);
        var seen = new List<string>();
        foreach (var value in new[] { "close, X-Hop", "X-Hop, close", "X-Hop,close", "Close, X-Hop" })
        {
            var request =
                "GET /api/records/echo/probe HTTP/1.1\r\n"
                + $"Host: {records.Address.Authority}\r\n"
                + $"Connection: {value}\r\n"
                + "X-Hop: secret\r\n\r\n";
            var response = await RawHttp.SendAsync(records.Address.Port, request, TestContext.Current.CancellationToken);
            var echo = Echo.Parse(response);
            seen.Add(value + " => " + string.Join("|", echo.Headers.TryGetValue("Connection", out var c) ? c : []));
        }

        Assert.Fail("probe: " + string.Join(" ;; ", seen));
    }
}
