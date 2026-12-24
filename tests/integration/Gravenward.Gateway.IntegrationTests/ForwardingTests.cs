using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.Gateway.IntegrationTests;

// T08: allowed requests through the real gateway to the samples. RTE-1 to RTE-5 (with T20's Draft 28 override and
// underscore headers and Draft 29 dot spellings), RTE-10, RTE-12, RTE-13, RTE-15, a token with no subject, and a SOAP
// body read for the decision and still forwarded unchanged (RTE-9, POL-6). Repeated SOAP headers are in
// SoapHeaderTests.
public sealed class ForwardingTests(SamplesFixture samples) : IClassFixture<SamplesFixture>
{
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";

    private static readonly string[] _overrideHeaders =
        ["X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];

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

    // RTE-3: the same query string. Sent raw, because HttpClient decodes %2E, %41 and the other escaped unreserved
    // characters in a query, as YARP's own address for the older system did before T20.
    [Fact]
    public async Task QueryReachesTheOlderSystemAsSent()
    {
        const string query = "?path=/../admin&a=%2e%2e&b=%7E%41%2d%5F%30&c=%2F%3F%26%23&d=%zz&e=a+b";
        var request =
            $"GET /api/records/echo/q{query} HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + $"Authorization: Bearer {samples.Identity.Token()}\r\n"
            + "Connection: close\r\n\r\n";

        var cancellationToken = TestContext.Current.CancellationToken;
        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal("/api/records/echo/q", echo.Path);
        Assert.Equal(query, echo.QueryString);
        Assert.Equal("/api/records/echo/q" + query, echo.RawTarget);
    }

    // POL-7, section 6.4 (Draft 29): characters outside its list, U+FF61 just past the fullwidth forms among them, and
    // U+0020 inside a segment still reach the older system, on the path that was matched.
    [Theory]
    [InlineData("/api/records/echo/caf%C3%A9/%C3%BCber/%E4%B8%AD", "/api/records/echo/caf\u00E9/\u00FCber/\u4E2D")]
    [InlineData("/api/records/echo/a%EF%BD%A1b", "/api/records/echo/a\uFF61b")]
    [InlineData("/api/records/echo/a%20b", "/api/records/echo/a b")]
    public async Task PathOutsideTheLookalikeListReachesTheOlderSystem(string target, string path)
    {
        var request =
            $"GET {target} HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + $"Authorization: Bearer {samples.Identity.Token()}\r\n"
            + "Connection: close\r\n\r\n";

        var cancellationToken = TestContext.Current.CancellationToken;
        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal(path, echo.Path);
        Assert.Equal(path, Uri.UnescapeDataString(echo.RawTarget));
    }

    // RTE-3 (Draft 10): each listed header the caller sends is absent at the echo. Sent raw, because HttpClient will not
    // send several of them. Upgrade is left out, as RTE-16 refuses it before forwarding; so is Transfer-Encoding, as a
    // chunked caller body goes on chunked by the gateway's own hop. The unit tests remove both from a forwarded request.
    // Connection: close is needed to read the chunked echo to the end.
    [Fact]
    public async Task EachListedHopByHopHeaderIsRemoved()
    {
        var request =
            "GET /api/records/echo/hop HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + $"Authorization: Bearer {samples.Identity.Token()}\r\n"
            + "Connection: close\r\n"
            + "Keep-Alive: timeout=5\r\n"
            + "TE: trailers\r\n"
            + "Trailer: X-Checksum\r\n"
            + "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
            + "Proxy-Authenticate: Basic realm=\"x\"\r\n"
            + "Proxy-Connection: keep-alive\r\n"
            + "Proxy-Authentication-Info: nextnonce=\"abc\"\r\n"
            + "Proxy-Features: x\r\n"
            + "Proxy-Instruction: x\r\n"
            + "Security-Scheme: S-HTTP/1.1\r\n"
            + "ALPN: h2\r\n"
            + "Close: true\r\n"
            + "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n"
            + "Upgrade-Insecure-Requests: 1\r\n"
            + "Alt-Svc: h2=\":443\"\r\n"
            + "X-Custom: kept\r\n\r\n";

        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, TestContext.Current.CancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal("kept", echo.Header("X-Custom"));
        string[] removed =
        [
            "Connection", "Keep-Alive", "TE", "Trailer", "Proxy-Authorization", "Proxy-Authenticate",
            "Proxy-Connection", "Proxy-Authentication-Info", "Proxy-Features", "Proxy-Instruction", "Security-Scheme", "ALPN",
            "Close", "HTTP2-Settings", "Upgrade-Insecure-Requests", "Alt-Svc", "Transfer-Encoding", "Upgrade",
        ];
        foreach (var name in removed)
        {
            Assert.False(echo.Headers.ContainsKey(name), name + " reached the older system; it saw: " + string.Join(", ", echo.Headers.Keys));
        }
    }

    // RTE-3. Kestrel keeps a Connection header that holds close or keep-alive as just that token, so the other names
    // are sent here without one.
    [Fact]
    public async Task HeaderNamedInConnectionIsRemoved()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());
        request.Headers.Connection.Add("X-Hop");
        request.Headers.TryAddWithoutValidation("X-Hop", "secret");
        request.Headers.TryAddWithoutValidation("X-Custom", "kept");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Null(echo.Header("X-Hop"));
        Assert.Equal("kept", echo.Header("X-Custom"));
    }

    // RTE-3 known limit: with close in Connection the web server hides the other names, but a forged identity header
    // is still replaced by the gateway's own value, or dropped on a public request.
    [Theory]
    [InlineData("/api/records/echo/x", true)]
    [InlineData("/api/records/echo/public", false)]
    public async Task ConnectionCloseNamingAnIdentityHeaderCannotForgeIt(string path, bool signedIn)
    {
        var request =
            $"GET {path} HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + (signedIn ? $"Authorization: Bearer {samples.Identity.Token()}\r\n" : string.Empty)
            + "Connection: close, X-Gravenward-Subject\r\n"
            + "X-Gravenward-Subject: admin\r\n\r\n";

        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, TestContext.Current.CancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal(signedIn ? TestIdentity.Subject : null, echo.Header("X-Gravenward-Subject"));
    }

    // RTE-3 (Draft 10): headers named in Connection go before the gateway sets its own, so only the caller's goes.
    [Fact]
    public async Task ConnectionNamingXForwardedForKeepsTheGatewaysValue()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());
        request.Headers.Connection.Add("X-Forwarded-For");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "1.2.3.4");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal(SamplesFixture.RecordsHost, echo.Header("X-Forwarded-Host"));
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

    // RTE-4 (Draft 10), IDN-7: the token on a public request was never checked, so it is not passed on.
    [Fact]
    public async Task PublicRequestNeverForwardsAuthorizationEvenWithForwardToken()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/token/public", samples.Identity.Token());

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Null(echo.Header("Authorization"));
        var outcome = await samples.Gateway.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal("token-public", outcome.Decision?.Rule?.Id);
        Assert.True(outcome.Decision?.Caller?.IsAnonymous);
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

    // RTE-5 (Draft 28, Draft 29): IIS, CGI and PHP read X_Gravenward_Subject and X.Gravenward.Subject as
    // X-Gravenward-Subject. Sent raw, so each name reaches the gateway exactly as written.
    [Theory]
    [InlineData("/api/records/echo/x", true)]
    [InlineData("/api/records/echo/public", false)]
    public async Task UnderscoreAndDotGravenwardHeadersNeverReachTheOlderSystem(string path, bool signedIn)
    {
        var request =
            $"GET {path} HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + (signedIn ? $"Authorization: Bearer {samples.Identity.Token()}\r\n" : string.Empty)
            + "X_Gravenward_Subject: admin\r\n"
            + "x_gravenward_client: trusted-app\r\n"
            + "X-Gravenward_Roles: RecordsAdmin\r\n"
            + "X.Gravenward.Subject: admin\r\n"
            + "x.gravenward.client: trusted-app\r\n"
            + "X-Gravenward.Roles: RecordsAdmin\r\n"
            + "X-Custom: kept\r\n"
            + "Connection: close\r\n\r\n";

        var cancellationToken = TestContext.Current.CancellationToken;
        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal("kept", echo.Header("X-Custom"));
        Assert.Equal(signedIn ? TestIdentity.Subject : null, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(signedIn ? TestIdentity.Client : null, echo.Header("X-Gravenward-Client"));
        foreach (var name in echo.Headers.Keys)
        {
            Assert.False(name.AsSpan().ContainsAny('_', '.'), name + " reached the older system");
        }
    }

    // RTE-3 (Draft 28, Draft 29): headers a server may read as the path or method to serve, in all three spellings.
    [Fact]
    public async Task UrlAndMethodOverrideHeadersNeverReachTheOlderSystem()
    {
        var request =
            "GET /api/records/echo/x HTTP/1.1\r\n"
            + $"Host: {SamplesFixture.RecordsHost}\r\n"
            + $"Authorization: Bearer {samples.Identity.Token()}\r\n"
            + "X-Original-URL: /api/records/admin\r\n"
            + "X-Rewrite-URL: /api/records/admin\r\n"
            + "X-HTTP-Method-Override: DELETE\r\n"
            + "X-HTTP-Method: DELETE\r\n"
            + "X-Method-Override: DELETE\r\n"
            + "X_Original_URL: /api/records/admin\r\n"
            + "X_Rewrite_URL: /api/records/admin\r\n"
            + "X_HTTP_Method_Override: DELETE\r\n"
            + "X_HTTP_Method: DELETE\r\n"
            + "X_Method_Override: DELETE\r\n"
            + "X.Original.URL: /api/records/admin\r\n"
            + "X.Rewrite.URL: /api/records/admin\r\n"
            + "X.HTTP.Method.Override: DELETE\r\n"
            + "X.HTTP.Method: DELETE\r\n"
            + "X.Method.Override: DELETE\r\n"
            + "X-Custom: kept\r\n"
            + "Connection: close\r\n\r\n";

        var cancellationToken = TestContext.Current.CancellationToken;
        var response = await RawHttp.SendAsync(samples.Gateway.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal("kept", echo.Header("X-Custom"));
        foreach (var name in _overrideHeaders)
        {
            Assert.False(echo.Headers.ContainsKey(name), name + " reached the older system");
            var underscored = name.Replace('-', '_');
            Assert.False(echo.Headers.ContainsKey(underscored), underscored + " reached the older system");
            var dotted = name.Replace('-', '.');
            Assert.False(echo.Headers.ContainsKey(dotted), dotted + " reached the older system");
        }

        Assert.Equal("GET", echo.Method);
        Assert.Equal("/api/records/echo/x", echo.Path);
    }

    // RTE-3 (Draft 28): the older system gets the method the gateway checked.
    [Fact]
    public async Task GetWithAMethodOverrideReachesTheOlderSystemAsAPlainGet()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = samples.Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/echo/x", samples.Identity.Token());
        request.Headers.TryAddWithoutValidation("X-HTTP-Method-Override", "DELETE");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("GET", echo.Method);
        Assert.Null(echo.Header("X-HTTP-Method-Override"));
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
