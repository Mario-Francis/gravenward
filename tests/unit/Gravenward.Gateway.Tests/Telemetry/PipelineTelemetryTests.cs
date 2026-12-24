using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Tests.Telemetry;

// T16, TEL-1 and TEL-2 in the pipeline: one server span per request that continues a valid incoming traceparent, the
// same one the audit trace_id comes from, and starts a new trace otherwise, never a child of the hosting layer's own
// activity; a name and attributes that carry the route, rule and SOAP operation but never the path or query; status
// Error for the gateway's own 5xx and not for an older system's 5xx passed on; and the request metrics by route,
// decision and reason (section 7.4).
[Collection(nameof(ProcessWideTelemetry))]
public sealed class PipelineTelemetryTests : IAsyncDisposable
{
    private const string _traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    private const string _parentId = "00f067aa0ba902b7";
    private const string _traceParent = $"00-{_traceId}-{_parentId}-01";
    private const string _queryValue = "q-value-7f3a9c";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend.invalid:8080
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://permits.invalid:8080
            protocol: soap
            rules:
              - id: status
                effect: allow
                soap_operation: [GetPermit]
                public: true
        """,
        "test-policy.yaml");

    private readonly Meter _meter = new(GatewayTelemetry.Name);
    private readonly InstrumentRecorder _instruments;
    private readonly SpanRecorder _spans = new();
    private readonly TempAuditFolder _audit = new();
    private readonly StatusForwarder _forwarder = new();
    private readonly Recorder _recorder = new();
    private readonly ServiceProvider _services;
    private readonly GatewayPipeline _pipeline;

    public PipelineTelemetryTests()
    {
        _instruments = new InstrumentRecorder(_meter);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddSingleton<IHostApplicationLifetime>(new FakeLifetime());
        services.AddSingleton<TimeProvider>(new FakeTime());
        services.AddSingleton(new GatewayMetrics(_meter));
        services.AddSingleton<IHttpForwarder>(_forwarder);
        services.TryAddSingleton<IDecisionRecorder>(_recorder);
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultListenPort),
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultHealthListenPort),
            [],
            _audit.Folder);
        GatewayHost.AddGatewayServices(services, _policy, settings);
        _services = services.BuildServiceProvider();
        _pipeline = _services.GetRequiredService<GatewayPipeline>();
    }

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        _spans.Dispose();
        _instruments.Dispose();
        _meter.Dispose();
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    // Section 7.7, TEL-1: the same strict check gives the span's parent and the audit trace_id.
    [Fact]
    public async Task ValidTraceparentIsTheParentAndTheAuditTraceId()
    {
        var context = NewContext("GET", "/api/items");
        context.Request.Headers["traceparent"] = _traceParent;
        context.Request.Headers["tracestate"] = "vendor=opaque";

        var span = await HandleAsync(context);

        Assert.Equal(ActivityKind.Server, span.Kind);
        Assert.Equal(_traceId, span.TraceId.ToHexString());
        Assert.Equal(_parentId, span.ParentSpanId.ToHexString());
        Assert.True(span.HasRemoteParent);
        Assert.Equal("vendor=opaque", span.TraceStateString);
        Assert.Equal(_traceId, Assert.Single(_recorder.Decisions).TraceId);
    }

    // An invalid header is a new root, and the audit log has no trace_id: the log is the same with export on or off.
    [Theory]
    [InlineData("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01")]
    [InlineData("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-00000000000000000000000000000000-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7")]
    [InlineData("not a traceparent")]
    public async Task InvalidTraceparentStartsANewTrace(string value)
    {
        var context = NewContext("GET", "/api/items");
        context.Request.Headers["traceparent"] = value;

        var span = await HandleAsync(context);

        AssertNewRoot(span);
        Assert.Null(Assert.Single(_recorder.Decisions).TraceId);
    }

    [Fact]
    public async Task TwoTraceparentLinesStartANewTrace()
    {
        var context = NewContext("GET", "/api/items");
        context.Request.Headers["traceparent"] = new StringValues([_traceParent, _traceParent]);

        AssertNewRoot(await HandleAsync(context));
        Assert.Null(Assert.Single(_recorder.Decisions).TraceId);
    }

    [Fact]
    public async Task NoTraceparentStartsANewTrace()
    {
        AssertNewRoot(await HandleAsync(NewContext("GET", "/api/items")));
        Assert.Null(Assert.Single(_recorder.Decisions).TraceId);
    }

    // ASP.NET Core's hosting activity is current when the pipeline runs; it is never the span's parent.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HostingActivityIsNeverTheParent(bool withTraceparent)
    {
        using var hosting = new Activity("Microsoft.AspNetCore.Hosting.HttpRequestIn");
        hosting.SetIdFormat(ActivityIdFormat.W3C);
        hosting.Start();
        var context = NewContext("GET", "/api/items");
        if (withTraceparent)
        {
            context.Request.Headers["traceparent"] = _traceParent;
        }

        var span = await HandleAsync(context);
        hosting.Stop();

        Assert.NotEqual(hosting.SpanId, span.ParentSpanId);
        Assert.NotEqual(hosting.TraceId, span.TraceId);
        if (withTraceparent)
        {
            Assert.Equal(_parentId, span.ParentSpanId.ToHexString());
        }
        else
        {
            AssertNewRoot(span);
        }
    }

    // AUD-11, section 8: the route, rule and status, never the path or a query value.
    [Fact]
    public async Task SpanNamesTheRouteAndRuleButNotThePathOrQuery()
    {
        var context = NewContext("GET", "/api/items/R-2001");
        context.Request.QueryString = new QueryString($"?secret={_queryValue}");
        _forwarder.Status = StatusCodes.Status200OK;

        var span = await HandleAsync(context);

        Assert.Equal("GET api", span.DisplayName);
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Equal(
            "gravenward.decision=allow,gravenward.reason=allowed,gravenward.request_id=" + RequestId(context)
                + ",gravenward.route_id=api,gravenward.rule_id=open,http.request.method=GET"
                + ",http.response.status_code=200",
            TagText(span));
        Assert.DoesNotContain(span.TagObjects, tag => $"{tag.Value}".Contains("/api/items", StringComparison.Ordinal));
        Assert.DoesNotContain(span.TagObjects, tag => $"{tag.Value}".Contains(_queryValue, StringComparison.Ordinal));
        Assert.DoesNotContain(_queryValue, span.DisplayName, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MethodOutsideTheStandardOnesIsOther()
    {
        var span = await HandleAsync(NewContext("FROB", "/api/items"));

        Assert.Equal("_OTHER api", span.DisplayName);
        Assert.Equal("_OTHER", span.GetTagItem(GatewayTelemetry.HttpRequestMethodAttribute));
    }

    [Fact]
    public async Task DenyWithoutARouteIsNamedByTheMethodAndIsNotAnError()
    {
        var span = await HandleAsync(NewContext("GET", "/nowhere"));

        Assert.Equal("GET", span.DisplayName);
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Null(span.GetTagItem(GatewayTelemetry.RouteIdAttribute));
        Assert.Equal("deny", span.GetTagItem(GatewayTelemetry.DecisionAttribute));
        Assert.Equal("no_route", span.GetTagItem(GatewayTelemetry.ReasonAttribute));
        Assert.Equal<object?>(404, span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
    }

    // A 5xx the gateway answers itself is an error, with the reason as its description.
    [Theory]
    [InlineData(ForwarderError.Request, 502, "upstream_error")]
    [InlineData(ForwarderError.RequestTimedOut, 504, "upstream_timeout")]
    [InlineData(ForwarderError.RequestCreation, 503, "internal_error")]
    public async Task GatewaysOwnFiveHundredsAreErrors(ForwarderError error, int status, string reason)
    {
        _forwarder.Error = error;

        var span = await HandleAsync(NewContext("GET", "/api/items"));

        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Equal(reason, span.StatusDescription);
        Assert.Equal<object?>(status, span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
        Assert.Equal(reason, span.GetTagItem(GatewayTelemetry.ReasonAttribute));
        Assert.Equal("allow", span.GetTagItem(GatewayTelemetry.DecisionAttribute));
    }

    // AUD-9: the allow was refused by the writer, so the request has no decision entry and counts as a deny.
    [Fact]
    public async Task AuditUnavailableIsAnErrorAndADeny()
    {
        _recorder.Refuse = true;

        var span = await HandleAsync(NewContext("GET", "/api/items"));

        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Equal<object?>(503, span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
        Assert.Equal("audit_unavailable", span.GetTagItem(GatewayTelemetry.ReasonAttribute));
        Assert.Equal("deny", span.GetTagItem(GatewayTelemetry.DecisionAttribute));
    }

    // RTE-17: the older system's body failed after its headers, and the gateway closed the connection. The span is an
    // error, and the older system's 200 that had started is not recorded as the request's status.
    [Fact]
    public async Task BodyFailingAfterTheHeadersIsAnErrorWithoutTheOlderSystemsStatus()
    {
        var context = NewContext("GET", "/api/items");
        var response = new StartableResponseFeature();
        context.Features.Set<IHttpResponseFeature>(response);
        _forwarder.Error = ForwarderError.ResponseBodyDestination;
        _forwarder.During = () =>
        {
            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Features.Get<GatewayRequest>()!.MarkUpstreamHeadersReceived();
            response.Started = true;
        };

        var span = await HandleAsync(context);

        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Equal("upstream_error", span.GetTagItem(GatewayTelemetry.ReasonAttribute));
        Assert.Equal("allow", span.GetTagItem(GatewayTelemetry.DecisionAttribute));
        Assert.Null(span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
    }

    // The older system's own 5xx is passed on: recorded, and not an error of the gateway's.
    [Fact]
    public async Task OlderSystemsFiveHundredPassedOnIsNotAnError()
    {
        _forwarder.Status = StatusCodes.Status503ServiceUnavailable;

        var span = await HandleAsync(NewContext("GET", "/api/items"));

        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Equal<object?>(503, span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
        Assert.Equal("allowed", span.GetTagItem(GatewayTelemetry.ReasonAttribute));
    }

    [Fact]
    public async Task SoapOperationIsOnTheSpan()
    {
        var context = NewContext("POST", "/PermitService.asmx");
        context.Request.ContentType = "text/xml; charset=utf-8";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(
            """<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">"""
            + """<soap:Body><m:GetPermit xmlns:m="urn:permits"/></soap:Body></soap:Envelope>"""));

        var span = await HandleAsync(context);

        Assert.Equal("POST permits", span.DisplayName);
        Assert.Equal("GetPermit", span.GetTagItem(GatewayTelemetry.SoapOperationAttribute));
        Assert.Equal("status", span.GetTagItem(GatewayTelemetry.RuleIdAttribute));
    }

    // TEL-2: gravenward.requests by route (left out without one), decision as in the decision entry, and reason; the
    // duration by route and decision.
    [Fact]
    public async Task RequestsAreCountedByRouteDecisionAndReason()
    {
        await HandleAsync(NewContext("GET", "/api/items"));
        await HandleAsync(NewContext("GET", "/nowhere"));
        _recorder.Refuse = true;
        await HandleAsync(NewContext("GET", "/api/items"));

        Assert.Equal(
            "gravenward.decision=allow,gravenward.reason=allowed,gravenward.route_id=api"
                + "|gravenward.decision=deny,gravenward.reason=no_route"
                + "|gravenward.decision=deny,gravenward.reason=audit_unavailable,gravenward.route_id=api",
            Tags(GatewayMetrics.RequestsName));
        Assert.All(_instruments.Of(GatewayMetrics.RequestsName), measurement => Assert.Equal(1d, measurement.Value));
        Assert.Equal(
            "gravenward.decision=allow,gravenward.route_id=api"
                + "|gravenward.decision=deny"
                + "|gravenward.decision=deny,gravenward.route_id=api",
            Tags(GatewayMetrics.RequestDurationName));
    }

    // Section 7.4: a caller that went away has no reason of its own, and counts as client_aborted; the allow entry was
    // written, so the decision is allow. No response was sent, so the span has no status code.
    [Fact]
    public async Task CallerThatWentAwayIsClientAborted()
    {
        using var gone = new CancellationTokenSource();
        var context = NewContext("GET", "/api/items");
        context.RequestAborted = gone.Token;
        _forwarder.Error = ForwarderError.RequestCanceled;
        _forwarder.During = gone.Cancel;

        await _pipeline.HandleAsync(context);

        var counted = Assert.Single(_instruments.Of(GatewayMetrics.RequestsName));
        Assert.Equal(
            "gravenward.decision=allow,gravenward.reason=client_aborted,gravenward.route_id=api", counted.TagText);
        var span = Assert.Single(_spans.Ended, span => span.Kind == ActivityKind.Server);
        Assert.Null(span.GetTagItem(GatewayTelemetry.HttpResponseStatusCodeAttribute));
        Assert.Equal("client_aborted", span.GetTagItem(GatewayTelemetry.ReasonAttribute));
    }

    // OPS-3: the stop records the request while its allow waits for the writer, and the allow is then not written. The
    // decision entry is not an allow, so the request counts as a deny.
    [Fact]
    public async Task AllowNotWrittenAfterTheStopRecordedTheRequestIsADeny()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pending = new TaskCompletionSource<DecisionEntryResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        _recorder.Pending = pending.Task;
        var inFlight = _services.GetRequiredService<InFlightRequests>();

        var handling = _pipeline.HandleAsync(NewContext("GET", "/api/items"));

        // Recorded only once the allow is queued and the request waits for its result.
        await Eventually.TrueAsync(
            () => inFlight.RecordRemainingAsShutdownAborted() == 1, () => "the stop did not record the request");
        pending.SetResult(DecisionEntryResult.NotWritten);
        await handling.WaitAsync(Eventually.Timeout, cancellationToken);

        var counted = Assert.Single(_instruments.Of(GatewayMetrics.RequestsName));
        Assert.Equal(
            "gravenward.decision=deny,gravenward.reason=shutdown_aborted,gravenward.route_id=api", counted.TagText);
        var span = Assert.Single(_spans.Ended, span => span.Kind == ActivityKind.Server);
        Assert.Equal("deny", span.GetTagItem(GatewayTelemetry.DecisionAttribute));
    }

    // The issuer is the policy's name for it, as the audit caller has it.
    [Fact]
    public void SpanCarriesTheIssuersPolicyName()
    {
        var span = RequestTracing.StartServerSpan("GET", incoming: null);
        Assert.NotNull(span);
        var outcome = new RequestOutcome
        {
            RequestId = "01JFZ8Q6Y3S5V7X9A1C3E5G7J9",
            SourceIp = null,
            Decision = null,
            Reason = "issuer_unavailable",
            UpstreamStatus = null,
            Duration = TimeSpan.Zero,
            AuditDecision = "deny",
            Issuer = "entra",
            ResponseStatus = 503,
        };

        RequestTracing.EndServerSpan(span, "GET", outcome);

        Assert.Equal("entra", span.GetTagItem(GatewayTelemetry.IssuerAttribute));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    private static void AssertNewRoot(Activity span)
    {
        Assert.Equal(default, span.ParentSpanId);
        Assert.False(span.HasRemoteParent);
        Assert.NotEqual(_traceId, span.TraceId.ToHexString());
        Assert.Null(span.TraceStateString);
    }

    private string Tags(string instrument) =>
        string.Join('|', _instruments.Of(instrument).Select(measurement => measurement.TagText));

    // X-Request-Id is set when the response starts, which a DefaultHttpContext never does, so the ID is the request's
    // own.
    private static string RequestId(HttpContext context) =>
        context.Features.Get<GatewayRequest>()?.RequestId ?? context.Response.Headers["X-Request-Id"].ToString();

    private static string TagText(Activity span) => string.Join(
        ',',
        span.TagObjects.OrderBy(tag => tag.Key, StringComparer.Ordinal).Select(tag => $"{tag.Key}={tag.Value}"));

    private static DefaultHttpContext NewContext(string method, string path)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Scheme = "http";
        context.Request.Path = path;
        context.Request.Headers.Host = "gateway.example.test";
        context.Features.Get<IHttpRequestFeature>()!.RawTarget = path;
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Response.Body = new MemoryStream();
        return context;
    }

    private async Task<Activity> HandleAsync(DefaultHttpContext context)
    {
        await _pipeline.HandleAsync(context);
        return _spans.Server(RequestId(context));
    }

    // Writes every allow at once unless told to refuse it.
    private sealed class Recorder : IDecisionRecorder
    {
        private readonly List<DecisionRecord> _decisions = [];

        public bool Refuse { get; set; }

        /// <summary>When set, an allow is queued and its result is this task.</summary>
        public Task<DecisionEntryResult>? Pending { get; set; }

        public IReadOnlyList<DecisionRecord> Decisions
        {
            get
            {
                lock (_decisions)
                {
                    return [.. _decisions];
                }
            }
        }

        public AllowHandOver RecordAllow(DecisionRecord decision)
        {
            Add(decision);
            if (Pending is { } pending)
            {
                return new AllowHandOver(queued: true, pending);
            }

            return Refuse ? AllowHandOver.Refused(DecisionEntryResult.NotWritten) : AllowHandOver.Written();
        }

        public void RecordDeny(DecisionRecord decision) => Add(decision);

        public void RecordCompletion(CompletionRecord completion)
        {
        }

        private void Add(DecisionRecord decision)
        {
            lock (_decisions)
            {
                _decisions.Add(decision);
            }
        }
    }

    // A response that has started once Started is set, as one does when the older system's headers are passed on.
    private sealed class StartableResponseFeature : HttpResponseFeature
    {
        public bool Started { get; set; }

        public override bool HasStarted => Started;
    }

    // Answers with a status, as an older system would, or fails as told. The overload with a token calls this one.
    private sealed class StatusForwarder : IHttpForwarder
    {
        public int Status { get; set; } = StatusCodes.Status200OK;

        public ForwarderError Error { get; set; } = ForwarderError.None;

        /// <summary>Runs while the request is with the older system.</summary>
        public Action? During { get; set; }

        public ValueTask<ForwarderError> SendAsync(
            HttpContext context,
            string destinationPrefix,
            HttpMessageInvoker httpClient,
            ForwarderRequestConfig requestConfig,
            HttpTransformer transformer)
        {
            During?.Invoke();
            if (Error == ForwarderError.None)
            {
                context.Response.StatusCode = Status;
            }

            return ValueTask.FromResult(Error);
        }
    }
}
