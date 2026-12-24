using Gravenward.SecurityTests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests;

// TST-6 header spoofing from a peer in GRAVENWARD_TRUSTED_PROXIES (RTE-6, RTE-19): only the hyphen X-Forwarded-For,
// -Proto and -Host are read and appended to; everything else a proxy might use for the client IP is removed.
public sealed class TrustedPeerHeaderTests(TrustedProxyGateway gateway) : IClassFixture<TrustedProxyGateway>
{
    private const string _target = "/api/records/echo/x";

    // A short IPv4 form such as 10.1 would read as 10.0.0.1, and a bracket or port would let one entry pass as another.
    [Theory]
    [SecurityCase("HDR-8")]
    [InlineData("203.0.113.7, not-an-address")]
    [InlineData("203.0.113.7, 10.1")]
    [InlineData("203.0.113.7, [2001:db8::1]:443")]
    [InlineData("203.0.113.7, 198.51.100.1:8080")]
    [InlineData("203.0.113.7,")]
    public async Task MalformedLastEntryGivesThePeerAsSourceIp(string forwardedFor)
    {
        var forwarded = await gateway.ForwardedAsync(
            RawRequest.Get(_target, gateway.Token(), "X-Forwarded-For: " + forwardedFor));

        Assert.Equal("127.0.0.1", Text(forwarded.Decision, "source_ip"));
        Assert.EndsWith(", 127.0.0.1", forwarded.Echo.Header("X-Forwarded-For"), StringComparison.Ordinal);

        // The positive control: a well-formed last entry is the source.
        var control = await gateway.ForwardedAsync(
            RawRequest.Get(_target, gateway.Token(), "X-Forwarded-For: 192.0.2.1, 203.0.113.7"));
        Assert.Equal("203.0.113.7", Text(control.Decision, "source_ip"));
        Assert.Equal("192.0.2.1, 203.0.113.7, 127.0.0.1", control.Echo.Header("X-Forwarded-For"));
    }

    [Fact]
    [SecurityCase("HDR-9")]
    public async Task ForwardedFromATrustedPeerIsRemoved()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "Forwarded: for=198.51.100.9;proto=https",
            "X-Forwarded-For: 203.0.113.7"));

        Assert.Null(forwarded.Echo.Header("Forwarded"));
        Assert.Equal("203.0.113.7, 127.0.0.1", forwarded.Echo.Header("X-Forwarded-For"));
        Assert.Equal("203.0.113.7", Text(forwarded.Decision, "source_ip"));
    }

    [Fact]
    [SecurityCase("HDR-17")]
    public async Task UnderscoreAndOtherClientIpHeadersFromATrustedPeerAreRemovedNotRead()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "X-Forwarded-For: 203.0.113.7",
            "X_Forwarded_For: 198.51.100.9",
            "X-Forwarded_Host: evil.example.test",
            "X-Forwarded-Port: 8443",
            "X-Real-IP: 198.51.100.9",
            "True-Client-IP: 198.51.100.9",
            "X-Client-IP: 198.51.100.9",
            "CF-Connecting-IP: 198.51.100.9"));

        var echo = forwarded.Echo;
        Assert.Equal("203.0.113.7, 127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal(RawRequest.Host, echo.Header("X-Forwarded-Host"));
        Assert.Equal("203.0.113.7", Text(forwarded.Decision, "source_ip"));
        Assert.Null(echo.Header("X-Forwarded-Port"));
        Assert.Null(echo.Header("X-Real-IP"));
        Assert.Null(echo.Header("True-Client-IP"));
        Assert.Null(echo.Header("X-Client-IP"));
        Assert.Null(echo.Header("CF-Connecting-IP"));
        HeaderSpoofingTests.AssertNoUnderscoreHeader(echo);
    }

    // RTE-6 (Draft 29): X.Forwarded.For is not X-Forwarded-For, so a trusted peer's is removed, not read or
    // appended to.
    [Fact]
    [SecurityCase("HDR-18")]
    public async Task DotForwardedHeadersFromATrustedPeerAreRemovedNotRead()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(
            _target,
            gateway.Token(),
            "X-Forwarded-For: 203.0.113.7",
            "X.Forwarded.For: 198.51.100.9",
            "X.Forwarded_Proto: https",
            "X-Forwarded.Host: evil.example.test",
            "X.Real.IP: 198.51.100.9"));

        var echo = forwarded.Echo;
        Assert.Equal("203.0.113.7, 127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal(RawRequest.Host, echo.Header("X-Forwarded-Host"));
        Assert.Equal("203.0.113.7", Text(forwarded.Decision, "source_ip"));
        HeaderSpoofingTests.AssertNoDotOrUnderscoreHeader(echo);
    }
}
