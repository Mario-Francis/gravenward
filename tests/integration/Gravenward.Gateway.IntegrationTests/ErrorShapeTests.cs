using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Core.Decisions;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.IntegrationTests;

// T08: errors the gateway answers itself, through Kestrel. RTE-11, RTE-14, RTE-16, POL-7 on the raw target, NFR-2,
// AUD-9.
public sealed class ErrorShapeTests(SamplesFixture samples) : IClassFixture<SamplesFixture>
{
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";

    // RTE-11: each reason has exactly the one shape. Upstream failures, issuer_unavailable, internal_error and
    // audit_unavailable are checked the same way in the tests that cause them.
    [Theory]
    [InlineData("no_route", HttpStatusCode.NotFound)]
    [InlineData("path_rejected", HttpStatusCode.BadRequest)]
    [InlineData("invalid_soap_request", HttpStatusCode.BadRequest)]
    [InlineData("invalid_xml", HttpStatusCode.BadRequest)]
    [InlineData("missing_token", HttpStatusCode.Unauthorized)]
    [InlineData("no_matching_rule", HttpStatusCode.Forbidden)]
    [InlineData("explicit_deny", HttpStatusCode.Forbidden)]
    [InlineData("soap_operation_unknown", HttpStatusCode.Forbidden)]
    [InlineData("soap_action_mismatch", HttpStatusCode.Forbidden)]
    [InlineData("body_too_large", HttpStatusCode.RequestEntityTooLarge)]
    public async Task EachErrorHasExactlyTheShape(string reason, HttpStatusCode status)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = RequestFor(reason);

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, status, reason, cancellationToken);
        Assert.False(response.Headers.Contains("Server"));
        Assert.Equal(status == HttpStatusCode.Unauthorized, response.Headers.Contains("WWW-Authenticate"));
    }

    // RTE-14 and IDN-1
    [Theory]
    [InlineData("missing_token")]
    [InlineData("invalid_token")]
    [InlineData("expired_token")]
    [InlineData("not_yet_valid")]
    [InlineData("wrong_issuer")]
    [InlineData("wrong_audience")]
    [InlineData("unsupported_algorithm")]
    public async Task EveryUnauthorizedReasonHasJustBearer(string reason)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x");
        if (UnauthorizedAuthorization(reason) is { } authorization)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.Unauthorized, reason, cancellationToken);
        Assert.Equal("Bearer", Assert.Single(response.Headers.GetValues("WWW-Authenticate")));
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Null(challenge.Parameter);
    }

    // Section 6.2 host rule. Sent raw, because HttpClient checks the Host it sends.
    [Fact]
    public async Task InvalidHostIsRefused()
    {
        var response = await RawHttp.SendAsync(
            samples.Gateway.MainPort,
            "GET /api/records/R-2001 HTTP/1.1\r\nHost: records..example.test\r\n\r\n",
            TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 400, "invalid_host");
    }

    // RTE-16 and section 3.2, before any other check: these targets have no route either.
    [Theory]
    [InlineData("GET /api/records/echo/ws HTTP/1.1\r\nHost: records.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")]
    [InlineData("GET /nowhere HTTP/1.1\r\nHost: records.example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n")]
    [InlineData("CONNECT records.example.test:443 HTTP/1.1\r\nHost: records.example.test:443\r\n\r\n")]
    public async Task UpgradesAreRefused(string request)
    {
        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 400, "upgrade_not_supported");
    }

    // POL-7: Kestrel removes dot segments before routing, so these would otherwise reach another path on the records
    // route (the comment gives it). The path step comes after the route is found (section 6.3), so each stays on it.
    [Theory]
    [InlineData("/api/records/x/%2e%2e/y")] // /api/records/y
    [InlineData("/api/records/a/b/%2E%2e/%2e%2e/x")] // /api/records/x
    [InlineData("/api/records/x/../y")] // /api/records/y
    [InlineData("/api/records/./R-2001")] // /api/records/R-2001
    [InlineData("/api/records/%252e%252e/x")] // /api/records/%2e%2e/x
    [InlineData("/api/records/a%2Fb")] // /api/records/a%2Fb
    [InlineData("/api/records/x%EF%BC%8F..%EF%BC%8FR-2001")] // /api/records/x／..／R-2001 (Draft 28)
    [InlineData("/api/records/R-2001%EF%BC%8E")] // /api/records/R-2001．
    [InlineData("/api/records/x%EF%BC%BC..%EF%BC%BCR-2001")] // /api/records/x＼..＼R-2001
    [InlineData("/api/records/x%E2%88%95..%E2%88%95R-2001")] // /api/records/x∕..∕R-2001
    [InlineData("/api/records/R-2001%EF%BC%9A%EF%BC%9A$DATA")] // /api/records/R-2001：：$DATA (Draft 29)
    [InlineData("/api/records/RECORD%EF%BD%9E%EF%BC%91")] // /api/records/RECORD～１
    [InlineData("/api/records/%EF%BC%B2-2001")] // /api/records/Ｒ-2001: a fullwidth letter
    [InlineData("/api/records/x%C2%A5..%C2%A5R-2001")] // /api/records/x¥..¥R-2001
    [InlineData("/api/records/x%E2%82%A9..%E2%82%A9R-2001")] // /api/records/x₩..₩R-2001
    [InlineData("/api/records/x%EF%B9%A8..%EF%B9%A8R-2001")] // /api/records/x﹨..﹨R-2001
    [InlineData("/api/records/R-2001%EF%B9%92")] // /api/records/R-2001﹒
    [InlineData("/api/records/R-2001%E2%80%A4")] // /api/records/R-2001․
    [InlineData("/api/records/R-2001%E3%80%80")] // /api/records/R-2001 followed by U+3000
    [InlineData("/api/records/R-2001%C2%A0")] // /api/records/R-2001 followed by U+00A0
    public async Task PathTricksArePathRejected(string target)
    {
        var request = $"GET {target} HTTP/1.1\r\nHost: {SamplesFixture.RecordsHost}\r\nAuthorization: Bearer {samples.Identity.Token()}\r\n\r\n";

        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 400, "path_rejected");
    }

    // Section 6.3: the route is found first, from the path Kestrel normalized to /api/x, which no route has.
    [Fact]
    public async Task DotSegmentsLeavingEveryRouteAreNoRoute()
    {
        var request = $"GET /api/records/%2e%2e/x HTTP/1.1\r\nHost: {SamplesFixture.RecordsHost}\r\nAuthorization: Bearer {samples.Identity.Token()}\r\n\r\n";

        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, TestContext.Current.CancellationToken);

        GatewayErrors.AssertRaw(response, 404, "no_route");
    }

    // NFR-2: the issuer counts as loaded but has no keys, so the token check throws inside the real pipeline.
    [Fact]
    public async Task FaultInTheTokenCheckIsInternalError()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var identity = new TestIdentity();
        identity.Provider.Unreachable = true;
        await using var gateway = await GatewayServer.StartAsync(
            SamplesFixture.Policy(samples.Records.Address, samples.Permits.HttpAddress), identity, cancellationToken, waitUntilReady: false);
        var registry = gateway.Services.GetRequiredService<IssuerRegistry>();
        Assert.Null(registry.TryMarkLoaded(registry.Get(TestIdentity.Name), TestIdentity.Authority));
        using var client = gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", identity.Token());

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.ServiceUnavailable, "internal_error", cancellationToken);
        var outcome = await gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.False(outcome.Decision?.IsAllowed);
        Assert.Null(outcome.UpstreamStatus);
    }

    // OPS-6, IDN-11: before the issuer has loaded once, its tokens get 503; public rules keep working.
    [Fact]
    public async Task IssuerNotLoadedYetIsIssuerUnavailable()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var identity = new TestIdentity();
        identity.Provider.Unreachable = true;
        await using var gateway = await GatewayServer.StartAsync(
            SamplesFixture.Policy(samples.Records.Address, samples.Permits.HttpAddress), identity, cancellationToken, waitUntilReady: false);
        using var client = gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", identity.Token());
        using var health = Records(HttpMethod.Get, "/api/records/health");

        using var response = await client.SendAsync(request, cancellationToken);
        using var healthResponse = await client.SendAsync(health, cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.ServiceUnavailable, "issuer_unavailable", cancellationToken);
        Assert.False(response.Headers.Contains("WWW-Authenticate"));
        Assert.Equal(HttpStatusCode.OK, healthResponse.StatusCode);
    }

    // AUD-9: an allowed request whose decision entry is not accepted is refused and never reaches the older system.
    [Fact]
    public async Task EntryNotAcceptedIsAuditUnavailable()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var counting = await TestUpstream.StartAsync(
            context => context.Response.WriteAsync("reached", context.RequestAborted), cancellationToken);
        await using var gateway = await GatewayServer.StartAsync(
            SamplesFixture.Policy(counting.Address, samples.Permits.HttpAddress),
            samples.Identity,
            cancellationToken,
            configureServices: services => services.AddSingleton<IDecisionRecorder>(new RefusingRecorder()));
        using var client = gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/health");

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.ServiceUnavailable, "audit_unavailable", cancellationToken);
        Assert.Equal(0, counting.Requests);
        var outcome = await gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("audit_unavailable", outcome.Reason);
        Assert.True(outcome.Decision?.IsAllowed);
    }

    private HttpRequestMessage RequestFor(string reason)
    {
        var token = samples.Identity.Token();
        switch (reason)
        {
            case "no_route":
                return Records(HttpMethod.Get, "/nowhere");
            case "path_rejected":
                return WithToken(Records(HttpMethod.Get, "/api/records/a;b"), token);
            case "invalid_soap_request":
                return WithToken(new HttpRequestMessage(HttpMethod.Get, new Uri("/PermitService.asmx", UriKind.Relative)), token);
            case "invalid_xml":
                return Soap("<soap:Envelope xmlns:soap=\"" + _soap11 + "\"><soap:Body>", token);
            case "missing_token":
                return Records(HttpMethod.Get, "/api/records/echo/x");
            case "no_matching_rule":
                return WithToken(Records(HttpMethod.Get, "/api/records/echo/x"), samples.Identity.Token(claims => claims.Remove("scp")));
            case "explicit_deny":
                return WithToken(Records(HttpMethod.Get, "/api/records/echo/locked"), token);
            case "soap_operation_unknown":
                return Soap(Envelope(string.Empty), token);
            case "soap_action_mismatch":
                var mismatch = Soap(Envelope($"<GetPermit xmlns=\"{_permitsNamespace}\"><PermitId>P-1001</PermitId></GetPermit>"), token);
                mismatch.Headers.TryAddWithoutValidation("SOAPAction", "\"urn:gravenward:samples:legacy-permits/DeletePermit\"");
                return mismatch;
            case "body_too_large":
                var large = WithToken(Records(HttpMethod.Post, "/api/records/echo/soap"), token);
                large.Content = new ByteArrayContent(new byte[(1024 * 1024) + 1]);
                large.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("text/xml; charset=utf-8");
                return large;
            default:
                throw new ArgumentOutOfRangeException(nameof(reason), reason, "no request for this reason");
        }
    }

    private string? UnauthorizedAuthorization(string reason)
    {
        var key = samples.Identity.Key;
        var now = DateTimeOffset.UtcNow;
        JsonObject Claims(Action<JsonObject> change)
        {
            var claims = TestIdentity.Claims();
            change(claims);
            return claims;
        }

        return reason switch
        {
            "missing_token" => null,
            "invalid_token" => "Bearer not-a-token",
            "expired_token" => "Bearer " + TestTokens.Sign(key, Claims(c =>
            {
                c["nbf"] = now.AddMinutes(-30).ToUnixTimeSeconds();
                c["exp"] = now.AddMinutes(-10).ToUnixTimeSeconds();
            })),
            "not_yet_valid" => "Bearer " + TestTokens.Sign(key, Claims(c =>
            {
                c["nbf"] = now.AddMinutes(10).ToUnixTimeSeconds();
                c["exp"] = now.AddMinutes(30).ToUnixTimeSeconds();
            })),
            "wrong_issuer" => "Bearer " + TestTokens.Sign(key, Claims(c => c["iss"] = "https://other.example.test/realms/test")),
            "wrong_audience" => "Bearer " + TestTokens.Sign(key, Claims(c => c["aud"] = "someone-else")),
            "unsupported_algorithm" => "Bearer " + TestTokens.Hs256WithPublicKey(key, TestIdentity.Claims()),
            _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "no token for this reason"),
        };
    }

    private static HttpRequestMessage Records(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        request.Headers.Host = SamplesFixture.RecordsHost;
        return request;
    }

    private static HttpRequestMessage WithToken(HttpRequestMessage request, string token)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static HttpRequestMessage Soap(string envelope, string token) =>
        WithToken(
            new HttpRequestMessage(HttpMethod.Post, new Uri("/PermitService.asmx", UriKind.Relative))
            {
                Content = new StringContent(envelope, Encoding.UTF8, "text/xml"),
            },
            token);

    private static string Envelope(string operation) =>
        $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{_soap11}"><soap:Body>{operation}</soap:Body></soap:Envelope>""";

    private sealed class RefusingRecorder : IDecisionRecorder
    {
        public AllowHandOver RecordAllow(DecisionRecord decision) => AllowHandOver.Refused(DecisionEntryResult.NotWritten);

        public void RecordDeny(DecisionRecord decision)
        {
        }

        public void RecordCompletion(CompletionRecord completion)
        {
        }
    }
}
