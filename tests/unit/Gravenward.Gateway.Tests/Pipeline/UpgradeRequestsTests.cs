using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-16 and section 3.2, which requests count as upgrades.
public sealed class UpgradeRequestsTests
{
    [Fact]
    public void WebSocketUpgradeHeader()
    {
        var context = Get();
        context.Request.Headers.Connection = "Upgrade";
        context.Request.Headers.Upgrade = "websocket";
        context.Request.Headers.SecWebSocketKey = "dGhlIHNhbXBsZSBub25jZQ==";

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void H2cUpgradeHeader()
    {
        var context = Get();
        context.Request.Headers.Connection = "Upgrade, HTTP2-Settings";
        context.Request.Headers.Upgrade = "h2c";

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void AnyUpgradeHeaderEvenWithoutConnectionUpgrade()
    {
        var context = Get();
        context.Request.Headers.Upgrade = "something/1.0";

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void ConnectMethod()
    {
        var context = Get();
        context.Request.Method = "CONNECT";

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void Http2ExtendedConnect()
    {
        var context = Get();
        context.Features.Set<IHttpExtendedConnectFeature>(new ExtendedConnect());

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void ProtocolPseudoHeader()
    {
        var context = Get();
        context.Request.Headers[":protocol"] = "websocket";

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Fact]
    public void UpgradableRequestFeature()
    {
        var context = Get();
        context.Features.Set<IHttpUpgradeFeature>(new Upgradable());

        Assert.True(UpgradeRequests.IsUpgrade(context));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("POST")]
    [InlineData("OPTIONS")]
    public void OrdinaryRequestIsNotAnUpgrade(string method)
    {
        var context = Get();
        context.Request.Method = method;
        context.Request.Headers.Connection = "keep-alive";

        Assert.False(UpgradeRequests.IsUpgrade(context));
    }

    private static DefaultHttpContext Get()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Path = "/api/records/echo";
        return context;
    }

    private sealed class ExtendedConnect : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => true;

        public string? Protocol => "websocket";

        public ValueTask<Stream> AcceptAsync() => throw new NotSupportedException();
    }

    private sealed class Upgradable : IHttpUpgradeFeature
    {
        public bool IsUpgradableRequest => true;

        public Task<Stream> UpgradeAsync() => throw new NotSupportedException();
    }
}
