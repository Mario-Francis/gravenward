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
        var request =
            "GET /api/records/echo/probe HTTP/1.1\r\n"
            + $"Host: {records.Address.Authority}\r\n"
            + "Connection: close, X-Hop\r\n"
            + "X-Hop: secret\r\n\r\n";

        var response = await RawHttp.SendAsync(records.Address.Port, request, TestContext.Current.CancellationToken);
        var echo = Echo.Parse(response);

        Assert.Fail("probe: " + string.Join(", ", echo.Headers.Select(pair => pair.Key + "=" + string.Join("|", pair.Value))));
    }
}
