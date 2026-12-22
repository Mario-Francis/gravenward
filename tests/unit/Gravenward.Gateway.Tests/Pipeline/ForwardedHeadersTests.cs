using System.Net;
using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-6 and RTE-19, the forwarded headers and source_ip.
public sealed class ForwardedHeadersTests
{
    private static readonly IPAddress _peer = IPAddress.Parse("10.0.0.5");

    [Fact]
    public void TrustedPeerAppendsThisHop()
    {
        var values = ForwardedHeaders.Compute(
            _peer, peerIsTrusted: true, "203.0.113.7", "https", "portal.example.test", "http", "gateway.internal:8080");

        Assert.Equal("203.0.113.7, 10.0.0.5", values.For);
        Assert.Equal("https, http", values.Proto);
        Assert.Equal("portal.example.test, gateway.internal:8080", values.Host);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), values.SourceIp);
    }

    [Fact]
    public void UntrustedPeerOverwritesEverything()
    {
        var values = ForwardedHeaders.Compute(
            _peer, peerIsTrusted: false, "203.0.113.7", "https", "portal.example.test", "http", "gateway.internal:8080");

        Assert.Equal("10.0.0.5", values.For);
        Assert.Equal("http", values.Proto);
        Assert.Equal("gateway.internal:8080", values.Host);
        Assert.Equal(_peer, values.SourceIp);
    }

    [Fact]
    public void SpoofedForwardedForFromAnUntrustedPeerIsReplaced()
    {
        var values = ForwardedHeaders.Compute(
            _peer, peerIsTrusted: false, new StringValues(["1.2.3.4", "127.0.0.1"]), default, default, "http", "gw");

        Assert.Equal("10.0.0.5", values.For);
        Assert.Equal(_peer, values.SourceIp);
    }

    [Fact]
    public void SeveralLinesAreCombinedBeforeAppending()
    {
        var values = ForwardedHeaders.Compute(
            _peer,
            peerIsTrusted: true,
            new StringValues(["198.51.100.1, 198.51.100.2", "203.0.113.7"]),
            new StringValues(["https", "http"]),
            new StringValues(["a.example.test", "b.example.test"]),
            "http",
            "gw");

        Assert.Equal("198.51.100.1, 198.51.100.2, 203.0.113.7, 10.0.0.5", values.For);
        Assert.Equal("https, http, http", values.Proto);
        Assert.Equal("a.example.test, b.example.test, gw", values.Host);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), values.SourceIp);
    }

    [Theory]
    [InlineData("203.0.113.7, not-an-address")]
    [InlineData("203.0.113.7, ")]
    [InlineData("127.1")]
    [InlineData("203.0.113.7:4321")]
    [InlineData("[2001:db8::1]")]
    [InlineData("fe80::1%eth0")]
    public void MalformedLastEntryFallsBackToThePeer(string forwardedFor)
    {
        var values = ForwardedHeaders.Compute(_peer, peerIsTrusted: true, forwardedFor, default, default, "http", "gw");

        Assert.Equal(_peer, values.SourceIp);
        Assert.EndsWith(", 10.0.0.5", values.For, StringComparison.Ordinal);
    }

    [Fact]
    public void IPv6LastEntryIsUsed()
    {
        var values = ForwardedHeaders.Compute(_peer, peerIsTrusted: true, "203.0.113.7, 2001:db8::1", default, default, "http", "gw");

        Assert.Equal(IPAddress.Parse("2001:db8::1"), values.SourceIp);
    }

    [Fact]
    public void MissingHeaderFromATrustedPeerIsJustThisHop()
    {
        var values = ForwardedHeaders.Compute(_peer, peerIsTrusted: true, default, default, default, "https", "gw:8443");

        Assert.Equal("10.0.0.5", values.For);
        Assert.Equal("https", values.Proto);
        Assert.Equal("gw:8443", values.Host);
        Assert.Equal(_peer, values.SourceIp);
    }

    [Fact]
    public void IPv4MappedPeerIsTheIPv4Address()
    {
        var mapped = IPAddress.Parse("::ffff:10.0.0.5");
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, 8080),
            new IPEndPoint(IPAddress.Loopback, 8081),
            [IPNetwork.Parse("10.0.0.0/24")]);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = mapped;
        context.Request.Scheme = "http";
        context.Request.Headers.Host = "gw";
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.7";

        var values = ForwardedHeaders.Compute(context, settings);

        Assert.Equal("203.0.113.7, 10.0.0.5", values.For);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), values.SourceIp);
    }

    [Fact]
    public void UntrustedIPv4MappedPeerIsRecordedAsIPv4()
    {
        var values = ForwardedHeaders.Compute(
            IPAddress.Parse("::ffff:192.0.2.9"), peerIsTrusted: false, default, default, default, "http", "gw");

        Assert.Equal("192.0.2.9", values.For);
        Assert.Equal(IPAddress.Parse("192.0.2.9"), values.SourceIp);
    }

    [Fact]
    public void UnknownPeerSendsNoForwardedFor()
    {
        var values = ForwardedHeaders.Compute(null, peerIsTrusted: true, "203.0.113.7", default, default, "http", "gw");

        Assert.Null(values.For);
        Assert.Null(values.SourceIp);
        Assert.Equal("http", values.Proto);
    }
}
