using System.Net;
using System.Text;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: the pipeline's own steps on an in-memory request (the integration tests forward for real). RTE-10, RTE-16 with
// HTTP/2 extended CONNECT, POL-7 on the raw target, RTE-9 before forwarding, and how forwarding failures map to 7.4.
public sealed class GatewayPipelineTests : IAsyncDisposable
{
    private const string _ulidPattern = "[0-9A-HJKMNP-TV-Z]{26}";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend.invalid:8080
            protocol: http
            max_body_mb: 1
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
        """,
        "test-policy.yaml");

    private readonly RecordingOutcomes _outcomes = new();
    private readonly ServiceProvider _services;
    private readonly GatewayPipeline _pipeline;

    public GatewayPipelineTests()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddSingleton<IHostApplicationLifetime>(new FakeLifetime());
        services.AddSingleton<TimeProvider>(new FakeTime());
        services.AddSingleton<IRequestOutcomeSink>(_outcomes);
        var settings = new GatewaySettings(GatewaySettings.DefaultClockSkewSeconds, allowHttpIssuers: false);
        GatewayHost.AddGatewayServices(services, _policy, settings);
        _services = services.BuildServiceProvider();
        _pipeline = _services.GetRequiredService<GatewayPipeline>();
    }

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task CallerRequestIdIsIgnored()
    {
        var context = NewContext("GET", "/nowhere");
        context.Request.Headers["X-Request-Id"] = "caller-chosen-id";

        await _pipeline.HandleAsync(context);

        var requestId = context.Response.Headers["X-Request-Id"].ToString();
        Assert.NotEqual("caller-chosen-id", requestId);
        AssertError(context, 404, "no_route");
    }

    [Fact]
    public async Task UpgradeIsRefusedBeforeAnyOtherCheck()
    {
        var context = NewContext("GET", "/nowhere", rawTarget: "/a/%2e%2e/b");
        context.Request.Headers.Host = "not a host";
        context.Request.Headers.Upgrade = "websocket";

        await _pipeline.HandleAsync(context);

        AssertError(context, 400, "upgrade_not_supported");
        Assert.Null(Assert.Single(_outcomes.All).Decision);
    }

    // RTE-16: an HTTP/2 client test is impractical here (cleartext HTTP/2 needs prior knowledge), so extended CONNECT is
    // checked with the feature Kestrel sets for it.
    [Fact]
    public async Task Http2ExtendedConnectIsRefused()
    {
        var context = NewContext("CONNECT", "/api/chat");
        context.Request.Protocol = "HTTP/2";
        context.Features.Set<IHttpExtendedConnectFeature>(new ExtendedConnect());

        await _pipeline.HandleAsync(context);

        AssertError(context, 400, "upgrade_not_supported");
    }

    [Fact]
    public async Task DotSegmentsInTheRawTargetArePathRejected()
    {
        // Kestrel has already turned /api/records/%2e%2e/x into /api/x.
        var context = NewContext("GET", "/api/x", rawTarget: "/api/records/%2e%2e/x");

        await _pipeline.HandleAsync(context);

        AssertError(context, 400, "path_rejected");
    }

    [Fact]
    public async Task ContentLengthOverTheLimitIsRefusedBeforeForwarding()
    {
        var context = NewContext("POST", "/api/upload");
        context.Request.ContentLength = (1024 * 1024) + 1;
        context.Request.Body = new MemoryStream(new byte[(1024 * 1024) + 1]);

        await _pipeline.HandleAsync(context);

        AssertError(context, 413, "body_too_large");
        var outcome = Assert.Single(_outcomes.All);
        Assert.Equal("body_too_large", outcome.Reason);
        Assert.Null(outcome.UpstreamStatus);
        Assert.True(outcome.Decision?.IsAllowed);
    }

    [Fact]
    public async Task OutcomeCarriesTheRequestIdSourceIpAndReason()
    {
        var context = NewContext("GET", "/nowhere");
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.44");

        await _pipeline.HandleAsync(context);

        var outcome = Assert.Single(_outcomes.All);
        Assert.Equal(context.Response.Headers["X-Request-Id"].ToString(), outcome.RequestId);
        Assert.Equal(IPAddress.Parse("192.0.2.44"), outcome.SourceIp);
        Assert.Equal("no_route", outcome.Reason);
        Assert.Equal("no_route", outcome.Decision?.Reason);
    }

    [Theory]
    [InlineData(ForwarderError.Request, 502, "upstream_error")]
    [InlineData(ForwarderError.RequestBodyDestination, 502, "upstream_error")]
    [InlineData(ForwarderError.ResponseHeaders, 502, "upstream_error")]
    [InlineData(ForwarderError.RequestTimedOut, 504, "upstream_timeout")]
    [InlineData(ForwarderError.RequestCreation, 503, "internal_error")]
    public void ForwardingFailuresBeforeTheResponseMapToTheErrorShape(ForwarderError error, int status, string reason)
    {
        var failure = GatewayPipeline.Classify(error, new HttpRequestException("x"), NewRequest(), callerGone: false);

        Assert.Equal(status, failure.StatusCode);
        Assert.Equal(reason, failure.Reason);
        Assert.False(failure.CloseConnection);
    }

    [Fact]
    public void TimeoutMarkedByTheUpstreamHandlerIsAlways504()
    {
        var request = NewRequest();
        request.MarkUpstreamTimedOut();

        var failure = GatewayPipeline.Classify(ForwarderError.RequestBodyClient, null, request, callerGone: false);

        Assert.Equal(504, failure.StatusCode);
        Assert.Equal("upstream_timeout", failure.Reason);
    }

    [Fact]
    public void BodyOverTheLimitIs413WhateverTheForwarderReports()
    {
        var request = NewRequest();
        request.MarkBodyTooLarge();

        var failure = GatewayPipeline.Classify(ForwarderError.RequestCanceled, null, request, callerGone: true);

        Assert.Equal(413, failure.StatusCode);
        Assert.Equal("body_too_large", failure.Reason);
    }

    [Fact]
    public void BodyFailureAfterTheHeadersClosesTheConnection()
    {
        var request = NewRequest();
        request.MarkUpstreamHeadersReceived();

        var stalled = GatewayPipeline.Classify(ForwarderError.ResponseBodyDestination, new TaskCanceledException(), request, callerGone: false);
        var broken = GatewayPipeline.Classify(ForwarderError.ResponseBodyDestination, new IOException("reset"), request, callerGone: false);

        Assert.Equal("upstream_timeout", stalled.Reason);
        Assert.True(stalled.CloseConnection);
        Assert.Equal("upstream_error", broken.Reason);
        Assert.True(broken.CloseConnection);
    }

    [Theory]
    [InlineData(ForwarderError.RequestBodyClient, false)]
    [InlineData(ForwarderError.ResponseBodyClient, false)]
    [InlineData(ForwarderError.RequestCanceled, true)]
    public void CallerGoneHasNoReason(ForwarderError error, bool callerGone)
    {
        var failure = GatewayPipeline.Classify(error, null, NewRequest(), callerGone);

        Assert.Null(failure.Reason);
        Assert.True(failure.CloseConnection);
    }

    private static GatewayRequest NewRequest() =>
        new("01JFZ8Q6Y3S5V7X9A1C3E5G7J9", new ForwardedValues("192.0.2.1", "http", "gw", IPAddress.Parse("192.0.2.1")));

    private static DefaultHttpContext NewContext(string method, string path, string? rawTarget = null)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Scheme = "http";
        context.Request.Path = path;
        context.Request.Headers.Host = "gateway.example.test";
        context.Features.Get<IHttpRequestFeature>()!.RawTarget = rawTarget ?? path;
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static void AssertError(DefaultHttpContext context, int status, string reason)
    {
        var requestId = context.Response.Headers["X-Request-Id"].ToString();
        var body = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(status, context.Response.StatusCode);
        Assert.Matches($@"\A{_ulidPattern}\z", requestId);
        Assert.Equal($$"""{"error":"{{reason}}","request_id":"{{requestId}}"}""", body);
    }

    private sealed class RecordingOutcomes : IRequestOutcomeSink
    {
        private readonly List<RequestOutcome> _all = [];

        public IReadOnlyList<RequestOutcome> All
        {
            get
            {
                lock (_all)
                {
                    return [.. _all];
                }
            }
        }

        public void Record(RequestOutcome outcome)
        {
            lock (_all)
            {
                _all.Add(outcome);
            }
        }
    }

    private sealed class ExtendedConnect : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => true;

        public string? Protocol => "websocket";

        public ValueTask<Stream> AcceptAsync() => throw new NotSupportedException();
    }
}
