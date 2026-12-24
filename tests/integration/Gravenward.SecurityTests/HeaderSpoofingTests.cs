using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.SecurityTests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests;

// TST-6 header spoofing (RTE-3 to RTE-6, RTE-10, RTE-12, RTE-13) from a peer that is not a trusted proxy. Each
// request is allowed, so the checks are on what the older system received; the positive control is X-Control, which
// every request carries and which must arrive unchanged. Trusted-peer cases are in TrustedPeerHeaderTests.
public sealed class HeaderSpoofingTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _target = "/api/records/echo/x";
    private const string _public = "/api/records/health";

    private static readonly string[] _overrideHeaders =
    [
        "X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override",
        "X_Original_URL", "X_Rewrite_URL", "X_HTTP_Method_Override", "X_HTTP_Method", "X_Method_Override",
    ];

    private static readonly string[] _clientIpHeaders =
    [
        "Forwarded", "X-Real-IP", "True-Client-IP", "X-Client-IP", "CF-Connecting-IP", "X_Real_IP", "True_Client_IP",
        "X_Client_IP", "CF_Connecting_IP", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded-Prefix",
        "X_Forwarded_For", "X_Forwarded_Proto", "X_Forwarded_Host",
    ];

    [Fact]
    [SecurityCase("HDR-1")]
    public async Task CallerGravenwardHeadersNeverReachTheOlderSystem()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "X-Gravenward-Subject: admin",
            "X-Gravenward-Client: trusted-app",
            "X-Gravenward-Roles: RecordsAdmin",
            "X-Gravenward-Operation: DeletePermit"));

        var echo = forwarded.Echo;
        Assert.Equal(TestIdentity.Subject, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(TestIdentity.Client, echo.Header("X-Gravenward-Client"));
        Assert.Null(echo.Header("X-Gravenward-Roles"));
        Assert.Null(echo.Header("X-Gravenward-Operation"));
    }

    [Fact]
    [SecurityCase("HDR-2")]
    public async Task ForgedRequestIdIsReplacedByTheGatewaysOwn()
    {
        var forwarded = await gateway.ForwardedAsync(
            RawRequest.Get(_target, gateway.Token(), "X-Gravenward-Request-Id: 01JFZ8Q6Y3S5V7X9A1C3E5G7J9"));

        Assert.Equal(forwarded.RequestId, forwarded.Echo.Header("X-Gravenward-Request-Id"));
        Assert.NotEqual("01JFZ8Q6Y3S5V7X9A1C3E5G7J9", forwarded.RequestId);
    }

    [Theory]
    [SecurityCase("HDR-3")]
    [InlineData("x-gravenward-subject")]
    [InlineData("X-GRAVENWARD-SUBJECT")]
    [InlineData("X-GrAvEnWaRd-SuBjEcT")]
    public async Task GravenwardHeadersInOtherCasesNeverReachTheOlderSystem(string headerName)
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(_target, gateway.Token(), headerName + ": admin"));

        Assert.Equal(TestIdentity.Subject, forwarded.Echo.Header("X-Gravenward-Subject"));
    }

    [Fact]
    [SecurityCase("HDR-4")]
    public async Task PublicRequestGetsNeitherIdentityHeaderEvenWhenForged()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _public,
            gateway.Token(),
            "X-Gravenward-Subject: admin",
            "X-Gravenward-Client: trusted-app"));

        Assert.Null(forwarded.Echo.Header("X-Gravenward-Subject"));
        Assert.Null(forwarded.Echo.Header("X-Gravenward-Client"));
        Assert.Equal("anonymous", Text(forwarded.Decision, "caller"));
    }

    [Fact]
    [SecurityCase("HDR-5")]
    public async Task ForgedSubjectWithATokenWithoutSubIsNotSent()
    {
        var token = gateway.Token(claims => claims.Remove("sub"));

        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(_target, token, "X-Gravenward-Subject: admin"));

        Assert.Null(forwarded.Echo.Header("X-Gravenward-Subject"));
        Assert.Equal(TestIdentity.Client, forwarded.Echo.Header("X-Gravenward-Client"));
    }

    // Kestrel passes on only "close" from a Connection header that holds it (RTE-3's known limit), so the first row
    // names the headers without it; either way the gateway's own values arrive.
    [Theory]
    [SecurityCase("HDR-6")]
    [InlineData("X-Gravenward-Subject, X-Gravenward-Request-Id, X-Forwarded-For, X-Forwarded-Host", true)]
    [InlineData("close, X-Gravenward-Subject, X-Forwarded-For", true)]
    [InlineData("close, X-Gravenward-Subject", false)]
    public async Task ConnectionNamingTheGatewaysHeadersCannotRemoveOrForgeThem(string connection, bool signedIn)
    {
        var request = RawRequest.Build(
            "GET",
            Encoding.ASCII.GetBytes(signedIn ? _target : _public),
            signedIn ? gateway.Token() : null,
            ["X-Gravenward-Subject: admin", "X-Forwarded-For: 203.0.113.7", "X-Forwarded-Host: evil.example.test"],
            body: null,
            connection);

        var forwarded = await gateway.ForwardedAsync(request);

        var echo = forwarded.Echo;
        Assert.Equal(signedIn ? TestIdentity.Subject : null, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(forwarded.RequestId, echo.Header("X-Gravenward-Request-Id"));
        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal(RawRequest.Host, echo.Header("X-Forwarded-Host"));
    }

    [Fact]
    [SecurityCase("HDR-7")]
    public async Task SpoofedForwardedHeadersFromAnUntrustedPeerAreOverwritten()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "X-Forwarded-For: 203.0.113.7",
            "X-Forwarded-For: 198.51.100.1",
            "X-Forwarded-Proto: https",
            "X-Forwarded-Host: evil.example.test"));

        var echo = forwarded.Echo;
        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal(RawRequest.Host, echo.Header("X-Forwarded-Host"));
        Assert.Equal("127.0.0.1", Text(forwarded.Decision, "source_ip"));
    }

    [Fact]
    [SecurityCase("HDR-9")]
    public async Task ForwardedFromAnUntrustedPeerIsRemoved()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target, gateway.Token(), "Forwarded: for=203.0.113.7;proto=https;host=evil.example.test"));

        Assert.Null(forwarded.Echo.Header("Forwarded"));
        Assert.Equal("127.0.0.1", Text(forwarded.Decision, "source_ip"));
    }

    // Not read, and passed on as any other header; the answer and the entries carry the gateway's own.
    [Fact]
    [SecurityCase("HDR-10")]
    public async Task CallerRequestIdIsIgnored()
    {
        var forwarded = await gateway.ForwardedAsync(
            RawRequest.Get(_target, gateway.Token(), "X-Request-Id: caller-chosen"));

        Assert.NotEqual("caller-chosen", forwarded.RequestId);
        Assert.Equal(forwarded.RequestId, Text(forwarded.Decision, "request_id"));
        Assert.Equal(forwarded.RequestId, forwarded.Echo.Header("X-Gravenward-Request-Id"));
        Assert.Equal("caller-chosen", forwarded.Echo.Header("X-Request-Id"));
    }

    [Fact]
    [SecurityCase("HDR-11")]
    public async Task CallerHostNeverReachesTheOlderSystem()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(_target, gateway.Token()));

        Assert.Equal(gateway.Upstream.Address.Authority, forwarded.Echo.Header("Host"));
        Assert.Equal(RawRequest.Host, forwarded.Echo.Header("X-Forwarded-Host"));
    }

    [Theory]
    [SecurityCase("HDR-12")]
    [InlineData("/api/records/echo/x", false)]
    [InlineData("/api/token/x", true)]
    [InlineData("/api/token/public", false)]
    public async Task AuthorizationReachesTheOlderSystemOnlyWhenForwardedForASignedInCaller(string target, bool kept)
    {
        var token = gateway.Token();

        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(target, token));

        Assert.Equal(kept ? "Bearer " + token : null, forwarded.Echo.Header("Authorization"));
    }

    [Fact]
    [SecurityCase("HDR-13")]
    public async Task ClaimsCannotAddOrSplitAHeader()
    {
        var token = gateway.Token(claims =>
        {
            claims["sub"] = "a b\r\nX-Injected: 1%\u00FC";
            claims["azp"] = "app\u0001\u65E5\u672C\r\n\r\nGET / HTTP/1.1";
        });

        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(_target, token));

        var echo = forwarded.Echo;
        Assert.Equal("a%20b%0D%0AX-Injected:%201%25%C3%BC", echo.Header("X-Gravenward-Subject"));
        Assert.Equal("app%01%E6%97%A5%E6%9C%AC%0D%0A%0D%0AGET%20/%20HTTP/1.1", echo.Header("X-Gravenward-Client"));
        Assert.Null(echo.Header("X-Injected"));
    }

    [Theory]
    [SecurityCase("HDR-14")]
    [InlineData(_target, true)]
    [InlineData(_public, false)]
    public async Task TwoSubjectLinesNeverReachTheOlderSystem(string target, bool signedIn)
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            target, gateway.Token(), "X-Gravenward-Subject: admin", "X-Gravenward-Subject: root"));

        Assert.Equal(signedIn ? TestIdentity.Subject : null, forwarded.Echo.Header("X-Gravenward-Subject"));
    }

    [Theory]
    [SecurityCase("HDR-15")]
    [InlineData(_target, true)]
    [InlineData(_public, false)]
    public async Task UnderscoreGravenwardHeadersNeverReachTheOlderSystem(string target, bool signedIn)
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            target,
            gateway.Token(),
            "X_Gravenward_Subject: admin",
            "x_gravenward_client: trusted-app",
            "X-Gravenward_Roles: RecordsAdmin",
            "X_GRAVENWARD_REQUEST_ID: forged"));

        var echo = forwarded.Echo;
        Assert.Equal(signedIn ? TestIdentity.Subject : null, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(signedIn ? TestIdentity.Client : null, echo.Header("X-Gravenward-Client"));
        Assert.Equal(forwarded.RequestId, echo.Header("X-Gravenward-Request-Id"));
        AssertNoUnderscoreHeader(echo);
    }

    [Fact]
    [SecurityCase("HDR-16")]
    public async Task UrlAndMethodOverrideHeadersNeverReachTheOlderSystem()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "X-Original-URL: /api/records/admin",
            "X-Rewrite-URL: /api/records/admin",
            "X-HTTP-Method-Override: DELETE",
            "X-HTTP-Method: DELETE",
            "X-Method-Override: DELETE",
            "X_Original_URL: /api/records/admin",
            "X_Rewrite_URL: /api/records/admin",
            "X_HTTP_Method_Override: DELETE",
            "X_HTTP_Method: DELETE",
            "X_Method_Override: DELETE"));

        Assert.Equal("GET", forwarded.Echo.Method);
        Assert.Equal(_target, forwarded.Echo.Path);
        foreach (var name in _overrideHeaders)
        {
            Assert.False(forwarded.Echo.Headers.ContainsKey(name), name + " reached the older system");
        }
    }

    [Fact]
    [SecurityCase("HDR-16")]
    public async Task GetWithAMethodOverrideReachesTheOlderSystemAsAPlainGet()
    {
        var forwarded = await gateway.ForwardedAsync(
            RawRequest.Get(_target, gateway.Token(), "X-HTTP-Method-Override: DELETE"));

        Assert.Equal("GET", forwarded.Echo.Method);
        Assert.Null(forwarded.Echo.Header("X-HTTP-Method-Override"));
    }

    [Fact]
    [SecurityCase("HDR-17")]
    public async Task OtherClientIpHeadersNeverReachTheOlderSystem()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            [.. _clientIpHeaders.Select(name => name + ": 198.51.100.9"), "X-Forwarded-For: 203.0.113.7"]));

        foreach (var name in _clientIpHeaders)
        {
            Assert.False(forwarded.Echo.Headers.ContainsKey(name), name + " reached the older system");
        }

        Assert.Equal("127.0.0.1", forwarded.Echo.Header("X-Forwarded-For"));
        Assert.Equal("127.0.0.1", Text(forwarded.Decision, "source_ip"));
    }

    // RTE-3, RTE-5, RTE-6 (Draft 29): IIS, CGI and PHP read '.' in a header name as '-' too, so each of these is the
    // header of the same name with hyphens.
    [Theory]
    [SecurityCase("HDR-18")]
    [InlineData(_target, true)]
    [InlineData(_public, false)]
    public async Task DotSpellingsOfRemovedHeadersNeverReachTheOlderSystem(string target, bool signedIn)
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            target,
            gateway.Token(),
            "X.Gravenward.Subject: admin",
            "x.gravenward.client: trusted-app",
            "X-Gravenward.Roles: RecordsAdmin",
            "X.GRAVENWARD_REQUEST.ID: forged",
            "X.Original.URL: /api/records/admin",
            "X.Rewrite.URL: /api/records/admin",
            "X.HTTP.Method.Override: DELETE",
            "X.HTTP.Method: DELETE",
            "X.Method.Override: DELETE",
            "X.Real.IP: 198.51.100.9",
            "True.Client.IP: 198.51.100.9",
            "X.Client.IP: 198.51.100.9",
            "CF.Connecting.IP: 198.51.100.9",
            "X.Forwarded.For: 198.51.100.9",
            "X.Forwarded.Proto: https",
            "X.Forwarded.Host: evil.example.test",
            "X.Forwarded.Port: 8443"));

        var echo = forwarded.Echo;
        Assert.Equal("GET", echo.Method);
        Assert.Equal(target, echo.Path);
        Assert.Equal(signedIn ? TestIdentity.Subject : null, echo.Header("X-Gravenward-Subject"));
        Assert.Equal(signedIn ? TestIdentity.Client : null, echo.Header("X-Gravenward-Client"));
        Assert.Equal(forwarded.RequestId, echo.Header("X-Gravenward-Request-Id"));
        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("127.0.0.1", Text(forwarded.Decision, "source_ip"));
        AssertNoDotOrUnderscoreHeader(echo);
    }

    internal static void AssertNoUnderscoreHeader(Echo echo)
    {
        foreach (var name in echo.Headers.Keys)
        {
            Assert.False(name.Contains('_', StringComparison.Ordinal), name + " reached the older system");
        }
    }

    internal static void AssertNoDotOrUnderscoreHeader(Echo echo)
    {
        foreach (var name in echo.Headers.Keys)
        {
            Assert.False(name.AsSpan().ContainsAny('.', '_'), name + " reached the older system");
        }
    }
}
