using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;

namespace Gravenward.Gateway.Tests.Telemetry;

// T16, TEL-1: the call to the older system is a client span, a child of the request's span, that names the upstream by
// the policy's host, port and scheme; the older system is sent traceparent 00-<trace>-<client span>-<flags>, and the
// caller's tracestate only with a valid traceparent. With no span (tracing off) the caller's headers go on as they
// came.
// TEL-2: the upstream duration, from sending to the response headers (RTE-17), by route and outcome.
[Collection(nameof(ProcessWideTelemetry))]
public sealed class UpstreamTelemetryTests : IDisposable
{
    private const string _callerTraceParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    private static readonly RoutePolicy _route = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: records
            match:
              path_prefix: /api/records
            upstream: https://records.internal.example:8443/base/
            protocol: http
            timeout_seconds: 1
            rules:
              - id: open
                effect: allow
                path: /api/records/**
                public: true
        """,
        "test-policy.yaml").Routes[0];

    private readonly Meter _meter = new(GatewayTelemetry.Name);
    private readonly InstrumentRecorder _instruments;
    private readonly SpanRecorder _spans = new();

    public UpstreamTelemetryTests()
    {
        _instruments = new InstrumentRecorder(_meter);
    }

    public void Dispose()
    {
        _spans.Dispose();
        _instruments.Dispose();
        _meter.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task OlderSystemIsSentTheClientSpanAsItsParent()
    {
        var incoming = new IncomingTrace(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            new ActivityContext(
                ActivityTraceId.CreateFromString("4bf92f3577b34da6a3ce929d0e0e4736"),
                ActivitySpanId.CreateFromString("00f067aa0ba902b7"),
                ActivityTraceFlags.Recorded,
                "vendor=opaque",
                isRemote: true));
        using var server = RequestTracing.StartServerSpan("GET", incoming);
        Assert.NotNull(server);
        var older = new OlderSystem(HttpStatusCode.OK);

        await SendAsync(older, Request(server, traceParentValid: true));

        var client = Assert.Single(_spans.Ended, span => span.Kind == ActivityKind.Client);
        Assert.Equal(server.TraceId, client.TraceId);
        Assert.Equal(server.SpanId, client.ParentSpanId);
        Assert.Equal(
            $"00-{client.TraceId.ToHexString()}-{client.SpanId.ToHexString()}-01", older.Header("traceparent"));
        Assert.Equal("vendor=opaque", older.Header("tracestate"));
        Assert.Equal("GET records", client.DisplayName);
        Assert.Equal(
            "gravenward.route_id=records,http.request.method=GET,http.response.status_code=200"
                + ",server.address=records.internal.example,server.port=8443,url.scheme=https",
            TagText(client));
        Assert.Equal(ActivityStatusCode.Unset, client.Status);
    }

    // A new trace: the caller's tracestate belongs to its own trace, which this one does not continue.
    [Fact]
    public async Task CallersTracestateIsDroppedWithoutAValidTraceparent()
    {
        using var server = RequestTracing.StartServerSpan("GET", incoming: null);
        Assert.NotNull(server);
        var older = new OlderSystem(HttpStatusCode.OK);
        var request = Request(server, traceParentValid: false);
        request.Headers.TryAddWithoutValidation("traceparent", "00-garbage");

        await SendAsync(older, request);

        var client = Assert.Single(_spans.Ended, span => span.Kind == ActivityKind.Client);
        Assert.Equal(
            $"00-{server.TraceId.ToHexString()}-{client.SpanId.ToHexString()}-01", older.Header("traceparent"));
        Assert.Null(older.Header("tracestate"));
    }

    // A span the sampler did not record is still passed on, with the sampled flag clear.
    [Fact]
    public async Task UnsampledTraceIsPassedOnUnsampled()
    {
        _spans.Dispose();
        using var unsampled = new SpanRecorder(sampled: false);
        using var server = RequestTracing.StartServerSpan("GET", incoming: null);
        Assert.NotNull(server);
        var older = new OlderSystem(HttpStatusCode.OK);

        await SendAsync(older, Request(server, traceParentValid: false));

        Assert.EndsWith("-00", older.Header("traceparent"), StringComparison.Ordinal);
        Assert.Contains(server.TraceId.ToHexString(), older.Header("traceparent"), StringComparison.Ordinal);
    }

    // TEL-4: with no span the headers are the caller's, as before T16.
    [Fact]
    public async Task WithoutASpanTheCallersHeadersGoOnUnchanged()
    {
        var older = new OlderSystem(HttpStatusCode.OK);
        var request = Request(server: null, traceParentValid: true);

        await SendAsync(older, request);

        Assert.Equal(_callerTraceParent, older.Header("traceparent"));
        Assert.Equal("vendor=opaque", older.Header("tracestate"));
        Assert.DoesNotContain(_spans.Ended, span => span.Kind == ActivityKind.Client);
    }

    [Fact]
    public async Task ResponseIsTimedAsResponse()
    {
        await SendAsync(
            new OlderSystem(HttpStatusCode.ServiceUnavailable), Request(server: null, traceParentValid: false));

        var measured = Assert.Single(_instruments.Of(GatewayMetrics.UpstreamDurationName));
        Assert.Equal("gravenward.route_id=records,gravenward.upstream.outcome=response", measured.TagText);
        Assert.True(measured.Value >= 0);
    }

    // RTE-17: no headers within timeout_seconds.
    [Fact]
    public async Task NoHeadersInTimeIsTimedAsTimeout()
    {
        using var server = RequestTracing.StartServerSpan("GET", incoming: null);
        var older = new OlderSystem(HttpStatusCode.OK) { Delay = Timeout.InfiniteTimeSpan };

        await Assert.ThrowsAsync<TaskCanceledException>(
            () => SendAsync(older, Request(server, traceParentValid: false)));

        Assert.Equal(
            "gravenward.route_id=records,gravenward.upstream.outcome=timeout",
            Assert.Single(_instruments.Of(GatewayMetrics.UpstreamDurationName)).TagText);
        var client = Assert.Single(_spans.Ended, span => span.Kind == ActivityKind.Client);
        Assert.Equal(ActivityStatusCode.Error, client.Status);
        Assert.Equal("timeout", client.GetTagItem(GatewayTelemetry.ErrorTypeAttribute));
    }

    [Fact]
    public async Task FailedCallIsTimedAsError()
    {
        var older = new OlderSystem(HttpStatusCode.OK) { Fault = new HttpRequestException("connection refused") };

        await Assert.ThrowsAsync<HttpRequestException>(
            () => SendAsync(older, Request(server: null, traceParentValid: false)));

        Assert.Equal(
            "gravenward.route_id=records,gravenward.upstream.outcome=error",
            Assert.Single(_instruments.Of(GatewayMetrics.UpstreamDurationName)).TagText);
    }

    // The caller went away, a stop aborted the call, or the body passed its limit.
    [Fact]
    public async Task CancelledCallIsTimedAsCanceled()
    {
        using var cancel = new CancellationTokenSource();
        var older = new OlderSystem(HttpStatusCode.OK) { Delay = Timeout.InfiniteTimeSpan, Started = cancel.Cancel };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => SendUntilAsync(older, Request(server: null, traceParentValid: false), cancel.Token));

        Assert.Equal(
            "gravenward.route_id=records,gravenward.upstream.outcome=canceled",
            Assert.Single(_instruments.Of(GatewayMetrics.UpstreamDurationName)).TagText);
    }

    private static HttpRequestMessage Request(Activity? server, bool traceParentValid)
    {
        var request = new HttpRequestMessage(
            HttpMethod.Get, "https://records.internal.example:8443/base/api/records/R-1");
        request.Headers.TryAddWithoutValidation("traceparent", _callerTraceParent);
        request.Headers.TryAddWithoutValidation("tracestate", "vendor=opaque");
        var forwarded = new ForwardedValues("192.0.2.1", "http", "gw", IPAddress.Parse("192.0.2.1"));
        var gatewayRequest = new GatewayRequest("01JFZ8Q6Y3S5V7X9A1C3E5G7J9", forwarded)
        {
            ServerSpan = server,
            TraceParentValid = traceParentValid,
        };
        request.Options.Set(GatewayRequest.OptionsKey, gatewayRequest);
        return request;
    }

    private static string TagText(Activity span) => string.Join(
        ',',
        span.TagObjects.OrderBy(tag => tag.Key, StringComparer.Ordinal).Select(tag => $"{tag.Key}={tag.Value}"));

    private Task SendAsync(OlderSystem older, HttpRequestMessage request) =>
        SendUntilAsync(older, request, CancellationToken.None);

    private async Task SendUntilAsync(OlderSystem older, HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, TestContext.Current.CancellationToken);
        using var invoker = new HttpMessageInvoker(
            new UpstreamTimeoutHandler(older, _route, new GatewayMetrics(_meter)), disposeHandler: true);
        using var response = await invoker.SendAsync(request, linked.Token);
    }

    // Answers with a status after a delay, or fails, and keeps the headers it was sent.
    private sealed class OlderSystem(HttpStatusCode status) : HttpMessageHandler
    {
        private HttpRequestHeaders? _headers;

        public TimeSpan Delay { get; init; } = TimeSpan.Zero;

        public Exception? Fault { get; init; }

        public Action? Started { get; init; }

        public string? Header(string name) =>
            _headers is { } headers && headers.TryGetValues(name, out var values) ? string.Join(",", values) : null;

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            _headers = request.Headers;
            Started?.Invoke();
            if (Fault is { } fault)
            {
                throw fault;
            }

            if (Delay != TimeSpan.Zero)
            {
                await Task.Delay(Delay, cancellationToken);
            }

            return new HttpResponseMessage(status);
        }
    }
}
