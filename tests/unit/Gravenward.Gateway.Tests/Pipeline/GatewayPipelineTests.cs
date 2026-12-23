using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: the pipeline's own steps on an in-memory request (the integration tests forward for real). RTE-10, RTE-16 with
// HTTP/2 extended CONNECT, POL-7 on the raw target, the decision entry before forwarding (AUD-9), RTE-9 before
// forwarding, faults before the decision (NFR-2), and how forwarding failures map to 7.4. T13: one decision entry per
// request and a completion after a forward, handed to a recording stand-in for the audit writer (the writer itself is
// in PipelineAuditTests).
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

    // A public rule for GetPermit only, so a request decided on any other operation is not allowed.
    private static readonly GatewayPolicy _soapPolicy = PolicyLoader.Parse(
        """
        version: 1
        routes:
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
        "test-soap-policy.yaml");

    private readonly RecordingOutcomes _outcomes = new();
    private readonly FixedRecorder _recorder = new(result: true);
    private readonly TempAuditFolder _audit = new();
    private readonly ServiceProvider _services;
    private readonly GatewayPipeline _pipeline;

    public GatewayPipelineTests()
    {
        _services = Services();
        _pipeline = _services.GetRequiredService<GatewayPipeline>();
    }

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        _audit.Dispose();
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
        var entry = Assert.Single(_recorder.Decisions);
        Assert.False(entry.IsAllowed);
        Assert.Equal("upgrade_not_supported", entry.Reason);
        Assert.Null(entry.RouteId);
        Assert.Empty(_recorder.Completions);
    }

    // RTE-16: an HTTP/2 client test is impractical here (cleartext HTTP/2 needs prior knowledge), so extended CONNECT is
    // checked with the feature Kestrel sets for it. The method is not CONNECT, so only the feature can refuse it.
    [Fact]
    public async Task Http2ExtendedConnectIsRefused()
    {
        var context = NewContext("GET", "/api/chat");
        context.Request.Protocol = "HTTP/2";
        context.Features.Set<IHttpExtendedConnectFeature>(new ExtendedConnect());

        await _pipeline.HandleAsync(context);

        AssertError(context, 400, "upgrade_not_supported");
    }

    [Fact]
    public async Task DotSegmentsInTheRawTargetArePathRejected()
    {
        // Kestrel has already turned /api/records/%2e%2e/x into /api/x, which is still on the route.
        var context = NewContext("GET", "/api/x", rawTarget: "/api/records/%2e%2e/x");

        await _pipeline.HandleAsync(context);

        AssertError(context, 400, "path_rejected");
        var decision = Assert.Single(_outcomes.All).Decision;
        Assert.Equal("path_rejected", decision?.Reason);
        Assert.Equal("api", decision?.Route?.Id);
    }

    // Section 6.3: the route comes first, so a raw target whose normalized path has no route is no_route.
    [Fact]
    public async Task DotSegmentsOffEveryRouteAreNoRoute()
    {
        var context = NewContext("GET", "/x", rawTarget: "/api/%2e%2e/x");

        await _pipeline.HandleAsync(context);

        AssertError(context, 404, "no_route");
    }

    [Fact]
    public async Task AsteriskFormIsCheckedAtThePathStep()
    {
        var onRoute = NewContext("OPTIONS", "/api", rawTarget: "*");
        var offRoute = NewContext("OPTIONS", string.Empty, rawTarget: "*");

        await _pipeline.HandleAsync(onRoute);
        await _pipeline.HandleAsync(offRoute);

        AssertError(onRoute, 400, "path_rejected");
        AssertError(offRoute, 404, "no_route");
    }

    // Section 4 step 5, AUD-9: the decision entry is handed over before anything is forwarded.
    [Fact]
    public async Task AllowedRequestIsRecordedBeforeItIsForwarded()
    {
        var steps = new List<string>();
        var recorder = new FixedRecorder(result: true, steps: steps);
        var forwarder = new RecordingForwarder(steps);
        await using var services = Services(added => added.AddSingleton<IDecisionRecorder>(recorder).AddSingleton<IHttpForwarder>(forwarder));
        var context = NewContext("GET", "/api/items");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        // Section 4 step 7: the completion entry comes after the forward.
        string[] expected = ["record", "forward", "complete"];
        Assert.Equal(expected, steps);
        var decision = Assert.Single(recorder.Decisions);
        Assert.True(decision.IsAllowed);
        Assert.Equal("allowed", decision.Reason);
        Assert.Equal("open", decision.RuleId);
        Assert.Equal(Assert.Single(_outcomes.All).RequestId, decision.RequestId);
        var completion = Assert.Single(recorder.Completions);
        Assert.Equal(decision.RequestId, completion.RequestId);
        Assert.Equal("allowed", completion.Reason);
        Assert.Equal("api", completion.RouteId);
    }

    [Fact]
    public async Task DeniedRequestIsRecordedToo()
    {
        var recorder = new FixedRecorder(result: true);
        await using var services = Services(added => added.AddSingleton<IDecisionRecorder>(recorder));
        var context = NewContext("GET", "/nowhere");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        var decision = Assert.Single(recorder.Decisions);
        Assert.False(decision.IsAllowed);
        Assert.Equal("no_route", decision.Reason);
        Assert.Empty(recorder.Completions);
    }

    // NFR-2: a recorder that throws is a fault of the gateway's own, not a writer that cannot write, and the allow it
    // could not write is followed by a deny for the fault, the request's one decision entry where it can be written.
    [Theory]
    [InlineData(false, "audit_unavailable")]
    [InlineData(true, "internal_error")]
    public async Task AllowedRequestIsNotForwardedWhenTheEntryIsNotAccepted(bool throws, string reason)
    {
        var recorder = new FixedRecorder(result: false, throws);
        var forwarder = new RecordingForwarder();
        await using var services = Services(added => added.AddSingleton<IDecisionRecorder>(recorder).AddSingleton<IHttpForwarder>(forwarder));
        var context = NewContext("GET", "/api/items");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        AssertError(context, 503, reason);
        Assert.Equal(0, forwarder.Calls);
        var outcome = Assert.Single(_outcomes.All);
        Assert.Equal(reason, outcome.Reason);
        Assert.True(outcome.Decision?.IsAllowed);
        Assert.Equal(throws ? "allow allowed,deny internal_error" : "allow allowed", Summary(recorder.Decisions));
        Assert.Empty(recorder.Completions);
    }

    // NFR-2: an entry the writer cannot hold (section 7.3) is a fault of the gateway's own too.
    [Fact]
    public async Task AllowWhoseEntryIsInvalidIsInternalError()
    {
        var recorder = new FixedRecorder(result: false, invalid: true);
        var forwarder = new RecordingForwarder();
        await using var services = Services(added => added.AddSingleton<IDecisionRecorder>(recorder).AddSingleton<IHttpForwarder>(forwarder));
        var context = NewContext("GET", "/api/items");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        AssertError(context, 503, "internal_error");
        Assert.Equal(0, forwarder.Calls);
        Assert.Equal("allow allowed,deny internal_error", Summary(recorder.Decisions));
        Assert.Empty(recorder.Completions);
    }

    // A deny is a deny whatever happens to its entry.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DenyKeepsItsResponseWhenTheEntryIsNotAccepted(bool throws)
    {
        var recorder = new FixedRecorder(result: false, throws);
        await using var services = Services(added => added.AddSingleton<IDecisionRecorder>(recorder));
        var context = NewContext("GET", "/nowhere");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        AssertError(context, 404, "no_route");
    }

    // NFR-2: a fault before the decision is a 503 in the error shape, never a forward.
    [Fact]
    public async Task FaultWhileWorkingOutForwardedHeadersIsInternalError()
    {
        var forwarder = new RecordingForwarder();
        await using var services = Services(added => added.AddSingleton<IHttpForwarder>(forwarder));
        var context = NewContext("GET", "/api/items");
        context.Features.Set<IHttpConnectionFeature>(new BrokenConnection());

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        AssertError(context, 503, "internal_error");
        Assert.Equal(0, forwarder.Calls);
        Assert.Null(Assert.Single(_outcomes.All).Decision);

        // Still one decision entry: a deny, with what was known before the fault.
        var entry = Assert.Single(_recorder.Decisions);
        Assert.False(entry.IsAllowed);
        Assert.Equal("internal_error", entry.Reason);
        Assert.Equal("GET", entry.Method);
        Assert.Equal("/api/items", entry.Path);
        Assert.Null(entry.SourceIp);
        Assert.Empty(_recorder.Completions);
    }

    [Fact]
    public async Task FaultInTheRequestIdUsesTheFallbackId()
    {
        await using var services = Services(added => added.AddSingleton<TimeProvider>(new BrokenTime()));
        var context = NewContext("GET", "/api/items");

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        var body = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(503, context.Response.StatusCode);
        Assert.Equal("00000000000000000000000000", context.Response.Headers["X-Request-Id"].ToString());
        Assert.Equal("""{"error":"internal_error","request_id":"00000000000000000000000000"}""", body);
        Assert.Equal("00000000000000000000000000", Assert.Single(_outcomes.All).RequestId);
        Assert.Equal("00000000000000000000000000", Assert.Single(_recorder.Decisions).RequestId);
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

        // The rules allowed it, but the request was refused, so its one decision entry is a deny and nothing completes.
        var entry = Assert.Single(_recorder.Decisions);
        Assert.False(entry.IsAllowed);
        Assert.Equal("body_too_large", entry.Reason);
        Assert.Equal("api", entry.RouteId);
        Assert.Null(entry.RuleId);
        Assert.True(entry.Caller?.IsAnonymous);
        Assert.Empty(_recorder.Completions);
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

    // POL-10: only `gravenward policy test` may name the SOAP operation. The gateway assembly cannot set it, because the
    // property is internal to Core and Core does not open its internals to the gateway.
    [Fact]
    public void GatewayCannotSetTheGivenSoapOperation()
    {
        var property = typeof(DecisionRequest).GetProperty("SoapOperation", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(property);
        Assert.NotNull(property.SetMethod);
        Assert.True(property.SetMethod.IsAssembly);

        string[] friends = [.. typeof(DecisionRequest).Assembly.GetCustomAttributes<InternalsVisibleToAttribute>().Select(friend => friend.AssemblyName)];
        var gateway = typeof(GatewayPipeline).Assembly.GetName().Name;
        Assert.NotNull(gateway);
        Assert.Contains("gravenward", friends);
        Assert.DoesNotContain(gateway, friends);
    }

    // Headers that name an operation do not change it: the gateway decides on the Body element.
    [Fact]
    public async Task SoapOperationAlwaysComesFromTheBody()
    {
        await using var services = Services(policy: _soapPolicy);
        var context = NewContext("POST", "/PermitService.asmx");
        context.Request.ContentType = "text/xml; charset=utf-8";
        context.Request.Headers["SoapOperation"] = "GetPermit";
        context.Request.Headers["X-Soap-Operation"] = "GetPermit";
        context.Request.Headers["X-Gravenward-Soap-Operation"] = "GetPermit";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(
            """<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><m:DeletePermit xmlns:m="urn:permits"/></soap:Body></soap:Envelope>"""));

        await services.GetRequiredService<GatewayPipeline>().HandleAsync(context);

        AssertError(context, 401, "missing_token");
        var decision = Assert.Single(_outcomes.All).Decision;
        Assert.Equal("permits", decision?.Route?.Id);
        Assert.Equal("DeletePermit", decision?.Operation);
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

    // RTE-17: the forwarder closes the caller's connection itself when the body fails after the response started, so the
    // caller looks gone; the error still decides.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BodyFailureAfterTheHeadersClosesTheConnection(bool callerGone)
    {
        var request = NewRequest();
        request.MarkUpstreamHeadersReceived();

        var stalled = GatewayPipeline.Classify(ForwarderError.ResponseBodyDestination, new TaskCanceledException(), request, callerGone);
        var broken = GatewayPipeline.Classify(ForwarderError.ResponseBodyDestination, new IOException("reset"), request, callerGone);

        Assert.Equal(504, stalled.StatusCode);
        Assert.Equal("upstream_timeout", stalled.Reason);
        Assert.True(stalled.CloseConnection);
        Assert.Equal(502, broken.StatusCode);
        Assert.Equal("upstream_error", broken.Reason);
        Assert.True(broken.CloseConnection);
    }

    [Theory]
    [InlineData(ForwarderError.Request, 502, "upstream_error")]
    [InlineData(ForwarderError.ResponseHeaders, 502, "upstream_error")]
    [InlineData(ForwarderError.RequestTimedOut, 504, "upstream_timeout")]
    [InlineData(ForwarderError.RequestCreation, 503, "internal_error")]
    public void FailuresOfTheOlderSystemOrTheGatewayAreNotCallerGone(ForwarderError error, int status, string reason)
    {
        var failure = GatewayPipeline.Classify(error, new HttpRequestException("x"), NewRequest(), callerGone: true);

        Assert.Equal(status, failure.StatusCode);
        Assert.Equal(reason, failure.Reason);
    }

    [Fact]
    public void TimeoutMarkedByTheUpstreamHandlerWinsOverCallerGone()
    {
        var request = NewRequest();
        request.MarkUpstreamTimedOut();

        var failure = GatewayPipeline.Classify(ForwarderError.RequestCanceled, new TaskCanceledException(), request, callerGone: true);

        Assert.Equal(504, failure.StatusCode);
        Assert.Equal("upstream_timeout", failure.Reason);
    }

    [Theory]
    [InlineData(ForwarderError.RequestBodyClient, false)]
    [InlineData(ForwarderError.ResponseBodyClient, false)]
    [InlineData(ForwarderError.RequestCanceled, true)]
    [InlineData(ForwarderError.RequestBodyCanceled, true)]
    [InlineData(ForwarderError.ResponseBodyCanceled, true)]
    [InlineData(ForwarderError.RequestBodyClient, true)]
    [InlineData(ForwarderError.ResponseBodyClient, true)]
    public void CallerGoneHasNoReason(ForwarderError error, bool callerGone)
    {
        var failure = GatewayPipeline.Classify(error, null, NewRequest(), callerGone);

        Assert.Null(failure.Reason);
        Assert.True(failure.CloseConnection);
    }

    // configure runs before the gateway's services are added, so what it registers is used in their place.
    private ServiceProvider Services(Action<IServiceCollection>? configure = null, GatewayPolicy? policy = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddSingleton<IHostApplicationLifetime>(new FakeLifetime());
        services.AddSingleton<TimeProvider>(new FakeTime());
        services.AddSingleton<IRequestOutcomeSink>(_outcomes);
        configure?.Invoke(services);
        services.TryAddSingleton<IDecisionRecorder>(_recorder);

        // The writer is built but never started here, so it touches nothing; its folder is still a temporary one.
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultListenPort),
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultHealthListenPort),
            [],
            _audit.Folder);
        GatewayHost.AddGatewayServices(services, policy ?? _policy, settings);
        return services.BuildServiceProvider();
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

    private static string Summary(IEnumerable<DecisionRecord> decisions) =>
        string.Join(',', decisions.Select(decision => (decision.IsAllowed ? "allow " : "deny ") + decision.Reason));

    // Answers every allow with result (written or not), or as invalid, or throws for every entry, as a recorder that
    // cannot build one would.
    private sealed class FixedRecorder(bool result, bool throws = false, List<string>? steps = null, bool invalid = false) : IDecisionRecorder
    {
        private readonly List<DecisionRecord> _decisions = [];
        private readonly List<CompletionRecord> _completions = [];

        public IReadOnlyList<DecisionRecord> Decisions => [.. _decisions];

        public IReadOnlyList<CompletionRecord> Completions => [.. _completions];

        public AllowHandOver RecordAllow(DecisionRecord decision)
        {
            Add(decision);
            if (invalid)
            {
                return AllowHandOver.Refused(DecisionEntryResult.Invalid);
            }

            return result ? AllowHandOver.Written() : AllowHandOver.Refused(DecisionEntryResult.NotWritten);
        }

        public void RecordDeny(DecisionRecord decision) => Add(decision);

        private void Add(DecisionRecord decision)
        {
            _decisions.Add(decision);
            steps?.Add("record");
            if (throws)
            {
                throw new IOException("the audit folder is not writable");
            }
        }

        public void RecordCompletion(CompletionRecord completion)
        {
            _completions.Add(completion);
            steps?.Add("complete");
        }
    }

    // Counts calls and forwards nothing. The overload with a token calls this one.
    private sealed class RecordingForwarder(List<string>? steps = null) : IHttpForwarder
    {
        public int Calls { get; private set; }

        public ValueTask<ForwarderError> SendAsync(
            HttpContext context,
            string destinationPrefix,
            HttpMessageInvoker httpClient,
            ForwarderRequestConfig requestConfig,
            HttpTransformer transformer)
        {
            Calls++;
            steps?.Add("forward");
            return ValueTask.FromResult(ForwarderError.None);
        }
    }

    // ForwardedHeaders reads the peer address before anything else does.
    private sealed class BrokenConnection : IHttpConnectionFeature
    {
        public string ConnectionId { get; set; } = "broken";

        public IPAddress? RemoteIpAddress
        {
            get => throw new InvalidOperationException("no peer address");
            set => throw new NotSupportedException();
        }

        public IPAddress? LocalIpAddress { get; set; }

        public int RemotePort { get; set; }

        public int LocalPort { get; set; }
    }

    // The request ID generator reads the clock first.
    private sealed class BrokenTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => throw new InvalidOperationException("no clock");
    }

    private sealed class ExtendedConnect : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => true;

        public string? Protocol => "websocket";

        public ValueTask<Stream> AcceptAsync() => throw new NotSupportedException();
    }
}
