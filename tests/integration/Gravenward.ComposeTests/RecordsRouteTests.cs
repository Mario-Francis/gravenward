using System.Net;
using System.Text.Json;
using Gravenward.ComposeTests.Support;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.ComposeTests;

// T18, TST-2 against the Compose stack: the records-rest route to LegacyRecords over http, with real Keycloak tokens.
// IDN-6: a client credentials token maps to the subject and client headers the older system sees (RTE-5, RTE-13).
// IDN-1, RTE-14: no token gives missing_token with a bare WWW-Authenticate: Bearer. IDN-10: a token without the
// gateway's audience gives wrong_audience. RTE-5, RTE-6, RTE-10: spoofed identity and forwarding headers and a
// caller's X-Request-Id never reach the older system. RTE-2 and RTE-16 on the same port.
public sealed class RecordsRouteTests
{
    private const string _spoofed = "spoofed-by-the-caller";

    [Fact]
    public async Task PublicHealthNeedsNoToken()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);

        using var response = await client.GetAsync(
            new Uri("/api/records/health", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"status":"ok"}""", await response.Content.ReadAsStringAsync(cancellationToken));
        Assert.Matches(GatewayErrors.Ulid(), Assert.Single(response.Headers.GetValues("X-Request-Id")));
    }

    // Sent raw, so that the one WWW-Authenticate line is seen exactly as it was sent.
    [Fact]
    public async Task RecordWithoutATokenGivesMissingTokenWithABareChallenge()
    {
        var stack = await ComposeStack.RequireAsync();

        var response = await RawHttp.SendAsync(
            stack.Gateway.Port,
            "GET /api/records/R-2001 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 401, "missing_token");
    }

    [Fact]
    public async Task ReaderTokenReadsARecord()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/R-2001", UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        Assert.Contains("R-2001", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ClientCredentialsTokenMapsToTheIdentityHeaders()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri("/api/records/echo/mapping", UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);

        using var response = await client.SendAsync(request, cancellationToken);

        var echo = await Echo.ReadAsync(response, cancellationToken);
        var subject = Realm.Claim(token, "sub");
        Assert.False(string.IsNullOrEmpty(subject), "the token has no sub");
        Assert.Equal(Realm.ReaderClient, Realm.Claim(token, "azp"));
        Assert.Equal(subject, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(Realm.ReaderClient, echo.Header("X-Gravenward-Client"));
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.Equal(requestId, echo.Header("X-Gravenward-Request-Id"));

        // RTE-4: the token stays at the gateway. RTE-12: the older system gets its own host name.
        Assert.Null(echo.Header("Authorization"));
        Assert.Equal("legacy-records:8080", echo.Header("Host"));
    }

    [Fact]
    public async Task TokenWithoutTheGatewayAudienceGivesWrongAudience()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.ToolClient, cancellationToken);
        Assert.DoesNotContain("permits-gateway", Audiences(token));

        var response = await RawHttp.SendAsync(
            stack.Gateway.Port,
            "GET /api/records/R-2001 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                + $"Authorization: Bearer {token}\r\n\r\n",
            cancellationToken);

        GatewayErrors.AssertRaw(response, 401, "wrong_audience");
    }

    [Fact]
    public async Task SpoofedGatewayHeadersAreRemovedAndTheRequestIdIsReplaced()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri("/api/records/echo/spoof", UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);
        request.Headers.TryAddWithoutValidation("X-Gravenward-Subject", _spoofed);
        request.Headers.TryAddWithoutValidation("X-Gravenward-Client", _spoofed);
        request.Headers.TryAddWithoutValidation("X-Gravenward-Request-Id", _spoofed);
        request.Headers.TryAddWithoutValidation("X-Gravenward-Role", "PermitsSupervisor");
        request.Headers.TryAddWithoutValidation("X-Request-Id", _spoofed);
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "203.0.113.7");
        request.Headers.TryAddWithoutValidation("X-Forwarded-Host", "spoofed.example.test");

        using var response = await client.SendAsync(request, cancellationToken);

        var echo = await Echo.ReadAsync(response, cancellationToken);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.NotEqual(_spoofed, requestId);
        Assert.Matches(GatewayErrors.Ulid(), requestId);
        Assert.Equal(Realm.Claim(token, "sub"), echo.Header("X-Gravenward-Subject"));
        Assert.Equal(Realm.ReaderClient, echo.Header("X-Gravenward-Client"));
        Assert.Equal(requestId, echo.Header("X-Gravenward-Request-Id"));
        Assert.Null(echo.Header("X-Gravenward-Role"));
        var forwardedFor = echo.Header("X-Forwarded-For") ?? string.Empty;
        Assert.DoesNotContain("203.0.113.7", forwardedFor, StringComparison.Ordinal);
        Assert.NotEqual("spoofed.example.test", echo.Header("X-Forwarded-Host"));
    }

    [Fact]
    public async Task UnknownPathGivesNoRoute()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);

        using var response = await client.GetAsync(new Uri("/api/nowhere", UriKind.Relative), cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.NotFound, "no_route", cancellationToken);
    }

    // RTE-16, before any other check.
    [Fact]
    public async Task WebSocketUpgradeIsRefused()
    {
        var stack = await ComposeStack.RequireAsync();

        var response = await RawHttp.SendAsync(
            stack.Gateway.Port,
            "GET /api/records/echo/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 400, "upgrade_not_supported");
    }

    private static List<string> Audiences(string token)
    {
        var payload = Realm.Payload(token);
        if (!payload.TryGetProperty("aud", out var audience))
        {
            return [];
        }

        return audience.ValueKind == JsonValueKind.Array
            ? [.. audience.EnumerateArray().Select(item => item.GetString() ?? string.Empty)]
            : [audience.GetString() ?? string.Empty];
    }
}
