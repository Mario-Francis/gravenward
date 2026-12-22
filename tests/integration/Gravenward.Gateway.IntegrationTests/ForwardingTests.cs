using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.Gateway.IntegrationTests;

// T08: allowed requests through the real gateway to the samples. RTE-1 to RTE-5, RTE-10, RTE-12, RTE-13, RTE-15, a
// token with no subject, and a SOAP body read for the decision and still forwarded unchanged (RTE-9, POL-6).
public sealed class ForwardingTests(SamplesFixture samples) : IClassFixture<SamplesFixture>
{
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";

    // RTE-1
    [Fact]
    public async Task TwoRoutesReachTwoServices()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();

        using var records = Records(HttpMethod.Get, "/api/records/R-2001", samples.Identity.Token());
        using var recordsResponse = await client.SendAsync(records, cancellationToken);
        using var permits = Permits(samples.Identity.Token());
        using var permitsResponse = await client.SendAsync(permits, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, recordsResponse.StatusCode);
        Assert.Contains("\"id\":\"R-2001\"", await recordsResponse.Content.ReadAsStringAsync(cancellationToken), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, permitsResponse.StatusCode);
        Assert.Contains("P-1001", await permitsResponse.Content.ReadAsStringAsync(cancellationToken), StringComparison.Ordinal);
    }

    // RTE-2: the records routes need their host, so the same path on another host matches no route either.
    [Theory]
    [InlineData("/nowhere", null)]
    [InlineData("/api/records/R-2001", "other.example.test")]
    public async Task UnknownPathIsNoRoute(string path, string? host)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Host = host;

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.NotFound, "no_route", cancellationToken);
    }

    // RTE-3
    [Fact]
    public async Task EchoShowsMethodPathQueryBodyAndHeadersWithoutHopByHop()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Put, "/api/records/echo/a/b?x=1&y=two%20words", samples.Identity.Token());
        request.Content = new StringContent("hello body", Encoding.UTF8, "text/plain");
        request.Headers.TryAddWithoutValidation("X-Custom", "kept");
        request.Headers.TryAddWithoutValidation("Keep-Alive", "timeout=5");
        request.Headers.TE.Add(new TransferCodingWithQualityHeaderValue("trailers"));
        request.Headers.Trailer.Add("X-Checksum");
        request.Headers.ProxyAuthorization = new AuthenticationHeaderValue("Basic", "dXNlcjpwYXNz");
        request.Headers.Connection.Add("X-Hop");
        request.Headers.TryAddWithoutValidation("X-Hop", "secret");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("PUT", echo.Method);
        Assert.Equal("/api/records/echo/a/b", echo.Path);
        Assert.Equal("?x=1&y=two%20words", echo.QueryString);
        Assert.Equal("/api/records/echo/a/b?x=1&y=two%20words", echo.RawTarget);
        Assert.Equal("hello body", echo.Body);
        Assert.Equal("kept", echo.Header("X-Custom"));
        Assert.Equal("text/plain; charset=utf-8", echo.Header("Content-Type"));
        Assert.Equal("10", echo.Header("Content-Length"));
        foreach (var name in new[] { "Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade", "TE", "Trailer", "Proxy-Authorization", "X-Hop" })
        {
            Assert.Null(echo.Header(name));
        }
    }

    // RTE-4
    [Fact]
    public async Task AuthorizationIsRemovedUnlessTheRouteForwardsIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        var token = samples.Identity.Token();

        using var plain = Records(HttpMethod.Get, "/api/records/echo/x", token);
        using var plainResponse = await client.SendAsync(plain, cancellationToken);
        var plainEcho = await Echo.ReadAsync(plainResponse, cancellationToken);
        using var forwarding = Records(HttpMethod.Get, "/api/records/echo/token/x", token);
        using var forwardingResponse = await client.SendAsync(forwarding, cancellationToken);
        var forwardingEcho = await Echo.ReadAsync(forwardingResponse, cancellationToken);

        Assert.Null(plainEcho.Header("Authorization"));
        Assert.Equal("Bearer " + token, forwardingEcho.Header("Authorization"));
    }

    // RTE-5
    [Fact]
    public async Task CallerSuppliedGravenwardHeadersNeverReachTheOlderSystem()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());
        request.Headers.TryAddWithoutValidation("X-Gravenward-Subject", "admin");
        request.Headers.TryAddWithoutValidation("X-Gravenward-Client", "trusted-app");
        request.Headers.TryAddWithoutValidation("X-Gravenward-Roles", "RecordsAdmin");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal(TestIdentity.Subject, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(TestIdentity.Client, echo.Header("X-Gravenward-Client"));
        Assert.Null(echo.Header("X-Gravenward-Roles"));
    }

    // RTE-10
    [Fact]
    public async Task CallerRequestIdIsIgnoredAndTheGatewaysIsReturned()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());
        request.Headers.TryAddWithoutValidation("X-Request-Id", "caller-chosen");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.Matches(GatewayErrors.Ulid(), requestId);
        Assert.Equal(requestId, echo.Header("X-Gravenward-Request-Id"));

        // Not read, and not removed either.
        Assert.Equal("caller-chosen", echo.Header("X-Request-Id"));
    }

    // RTE-12
    [Fact]
    public async Task OlderSystemGetsItsOwnHostAndTheCallersInForwardedHost()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal(samples.Records.Address.Authority, echo.Header("Host"));
        Assert.Equal(SamplesFixture.RecordsHost, echo.Header("X-Forwarded-Host"));
    }

    // RTE-13
    [Fact]
    public async Task IdentityClaimsArrivePercentEncoded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        var token = samples.Identity.Token(claims =>
        {
            claims["sub"] = "a b\r\nX-Injected: 1%ü";
            claims["azp"] = "app\u0001日本";
        });
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", token);

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("a%20b%0D%0AX-Injected:%201%25%C3%BC", echo.Header("X-Gravenward-Subject"));
        Assert.Equal("app%01%E6%97%A5%E6%9C%AC", echo.Header("X-Gravenward-Client"));
        Assert.Null(echo.Header("X-Injected"));
    }

    // RTE-13, and the owner's decision for T08: a token with no subject is still a signed-in caller.
    [Fact]
    public async Task TokenWithNoSubjectIsSignedInWithoutASubjectHeader()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token(claims => claims.Remove("sub")));
        request.Headers.TryAddWithoutValidation("X-Gravenward-Subject", "admin");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Null(echo.Header("X-Gravenward-Subject"));
        Assert.Equal(TestIdentity.Client, echo.Header("X-Gravenward-Client"));
        var outcome = await samples.Gateway.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        var caller = outcome.Decision?.Caller;
        Assert.NotNull(caller);
        Assert.False(caller.IsAnonymous);
        Assert.Null(caller.Subject);
        Assert.Equal(TestIdentity.Name, caller.Issuer);
    }

    // RTE-13, IDN-7: a public request carries no identity, even with a valid token and forged headers.
    [Fact]
    public async Task PublicRequestGetsNeitherIdentityHeader()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/public", samples.Identity.Token());
        request.Headers.TryAddWithoutValidation("X-Gravenward-Subject", "admin");
        request.Headers.TryAddWithoutValidation("X-Gravenward-Client", "trusted-app");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Null(echo.Header("X-Gravenward-Subject"));
        Assert.Null(echo.Header("X-Gravenward-Client"));
        Assert.Matches(GatewayErrors.Ulid(), echo.Header("X-Gravenward-Request-Id"));
    }

    // RTE-15 and section 3.2
    [Fact]
    public async Task PreflightWithoutATokenIsUnauthorized()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Preflight("/api/records/echo/x");

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.Unauthorized, "missing_token", cancellationToken);
        Assert.Equal("Bearer", Assert.Single(response.Headers.GetValues("WWW-Authenticate")));
    }

    // RTE-15
    [Fact]
    public async Task PreflightAllowedByAPublicRuleIsForwarded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Preflight("/api/records/echo/preflight");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("OPTIONS", echo.Method);
        Assert.Equal("https://portal.example.test", echo.Header("Origin"));
        Assert.Equal("DELETE", echo.Header("Access-Control-Request-Method"));
    }

    // RTE-9, POL-6: the SOAP reader has read the body for the decision; the older system still gets every byte.
    [Theory]
    [InlineData(false, 100)]
    [InlineData(true, 100)]
    [InlineData(false, 200_000)]
    [InlineData(true, 200_000)]
    public async Task SoapBodyIsForwardedUnchanged(bool chunked, int padding)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        var envelope = Encoding.UTF8.GetBytes(
            $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{_soap11}"><soap:Body><GetPermit xmlns="{_permitsNamespace}"><PermitId>P-1001</PermitId><Note>{new string('x', padding)}</Note></GetPermit></soap:Body></soap:Envelope>""");
        using var request = Records(HttpMethod.Post, "/api/records/echo/soap", samples.Identity.Token());
        request.Content = chunked ? new StreamContent(new UnknownLengthStream(envelope)) : new ByteArrayContent(envelope);
        request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("text/xml; charset=utf-8");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal(envelope.Length, echo.BodyLength);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(envelope)), echo.BodySha256);
        Assert.Equal(chunked ? null : envelope.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), echo.Header("Content-Length"));
    }

    private static HttpRequestMessage Records(HttpMethod method, string path, string? token)
    {
        var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        request.Headers.Host = SamplesFixture.RecordsHost;
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return request;
    }

    private static HttpRequestMessage Permits(string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/PermitService.asmx", UriKind.Relative))
        {
            Content = new StringContent(
                $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{_soap11}"><soap:Body><GetPermit xmlns="{_permitsNamespace}"><PermitId>P-1001</PermitId></GetPermit></soap:Body></soap:Envelope>""",
                Encoding.UTF8,
                "text/xml"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static HttpRequestMessage Preflight(string path)
    {
        var request = Records(HttpMethod.Options, path, token: null);
        request.Headers.TryAddWithoutValidation("Origin", "https://portal.example.test");
        request.Headers.TryAddWithoutValidation("Access-Control-Request-Method", "DELETE");
        request.Headers.TryAddWithoutValidation("Access-Control-Request-Headers", "authorization");
        return request;
    }
}
