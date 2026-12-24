using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// Every main-port request (section 4): request ID, upgrade refusal, decision, decision entry, then forwarding of an
/// allowed request, mapping of upstream failures to the error shape, and the completion entry. Each request has exactly
/// one decision entry, allow or deny, and a forwarded one also a completion entry after it (section 7.7). A request still
/// running when a stop's time for requests in flight is up is aborted and recorded as <c>shutdown_aborted</c> (OPS-3).
/// Each request has a server span (TEL-1, <see cref="RequestTracing"/>), and its outcome goes to every
/// <see cref="IRequestOutcomeSink"/>, the request metrics among them (TEL-2). Nothing here is logged.
/// </summary>
internal sealed class GatewayPipeline
{
    private const string _upgradeNotSupported = "upgrade_not_supported";
    private const string _auditUnavailable = "audit_unavailable";
    private const string _bodyTooLarge = "body_too_large";
    private const string _upstreamError = "upstream_error";
    private const string _upstreamTimeout = "upstream_timeout";
    private const string _internalError = "internal_error";
    private const string _soapActionHeader = "SOAPAction";

    // NFR-2: the error body still needs an ID when the generator itself failed.
    private const string _fallbackRequestId = "00000000000000000000000000";

    private readonly RequestIdGenerator _requestIds;
    private readonly DecisionEngine _engine;
    private readonly BearerTokenValidator _validator;
    private readonly GatewaySettings _settings;
    private readonly UpstreamClients _upstreams;
    private readonly IHttpForwarder _forwarder;
    private readonly GatewayTransformer _transformer;
    private readonly IRequestOutcomeSink[] _outcomes;
    private readonly IDecisionRecorder _decisions;
    private readonly InFlightRequests _inFlight;
    private readonly TimeProvider _timeProvider;
    private readonly long _maxDecisionBodyBytes;

    public GatewayPipeline(
        GatewayPolicy policy,
        RequestIdGenerator requestIds,
        DecisionEngine engine,
        BearerTokenValidator validator,
        GatewaySettings settings,
        UpstreamClients upstreams,
        IHttpForwarder forwarder,
        GatewayTransformer transformer,
        IEnumerable<IRequestOutcomeSink> outcomes,
        IDecisionRecorder decisions,
        InFlightRequests inFlight,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(requestIds);
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(validator);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(upstreams);
        ArgumentNullException.ThrowIfNull(forwarder);
        ArgumentNullException.ThrowIfNull(transformer);
        ArgumentNullException.ThrowIfNull(outcomes);
        ArgumentNullException.ThrowIfNull(decisions);
        ArgumentNullException.ThrowIfNull(inFlight);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _requestIds = requestIds;
        _engine = engine;
        _validator = validator;
        _settings = settings;
        _upstreams = upstreams;
        _forwarder = forwarder;
        _transformer = transformer;
        _outcomes = [.. outcomes];
        _decisions = decisions;
        _inFlight = inFlight;
        _timeProvider = timeProvider;

        // Only SOAP routes read the body for the decision, and the SOAP reader stops one byte past its route's limit.
        _maxDecisionBodyBytes = policy.Routes
            .Where(route => route.Protocol == RouteProtocol.Soap)
            .Select(route => route.MaxBodyBytes + 1)
            .DefaultIfEmpty(0)
            .Max();
    }

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var started = _timeProvider.GetTimestamp();

        // Before the request is in flight, so that a stop never records it without its ID (OPS-3). A generator that
        // fails is answered below as any other fault (NFR-2), with the fallback ID.
        string? requestId;
        try
        {
            requestId = _requestIds.Next();
        }
        catch (Exception)
        {
            requestId = null;
        }

        var audit = new RequestAudit(this, started, requestId);
        _inFlight.Enter(audit);
        try
        {
            await HandleCoreAsync(context, audit);
        }
        finally
        {
            _inFlight.Exit(audit);
        }
    }

    private async Task HandleCoreAsync(HttpContext context, RequestAudit audit)
    {
        // TEL-1, section 7.7: one strict reading of traceparent gives both the span's parent and the audit trace_id.
        IncomingTrace? incoming = null;
        try
        {
            incoming = TraceParent.Read(context.Request.Headers);
        }
        catch (Exception)
        {
            // Read as no traceparent: the span starts a trace of its own, and the entries have no trace_id.
        }

        var span = RequestTracing.StartServerSpan(context.Request.Method, incoming);
        GatewayRequest? request = null;
        ReplayableBodyStream? body = null;
        CancellationTokenSource? cancelRequest = null;
        Ending ending;
        try
        {
            // The caller going away, or a stop that has given the requests in flight their time (OPS-3).
            cancelRequest = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, _inFlight.Aborting);

            // RTE-10: an X-Request-Id sent by the caller is never read, and one from the older system is replaced.
            var requestId = audit.GeneratedRequestId ?? throw new InvalidOperationException("No request ID could be generated.");
            context.Response.OnStarting(
                static state =>
                {
                    var (response, id) = ((HttpResponse, string))state;
                    response.Headers[RequestIdGenerator.HeaderName] = id;
                    return Task.CompletedTask;
                },
                (context.Response, requestId));

            // AUD-11: the path as matched, without the query string.
            audit.Method = context.Request.Method;
            audit.Path = context.Request.Path.Value;
            audit.TraceId = incoming?.TraceId;
            request = new GatewayRequest(requestId, ForwardedHeaders.Compute(context, _settings))
            {
                ServerSpan = span,
                TraceParentValid = incoming is not null,
            };
            audit.Request = request;
            audit.SourceIp = request.SourceIp?.ToString();
            context.Features.Set(request);
            body = new ReplayableBodyStream(context.Request.Body, _maxDecisionBodyBytes);
            ending = await ProcessAsync(context, request, audit, body, cancelRequest.Token);
        }
        catch (Exception ex) when (context.RequestAborted.IsCancellationRequested
            || (ex is OperationCanceledException && _inFlight.IsAborting))
        {
            // Read before the abort, which cancels RequestAborted itself. A caller that went away is client_aborted even
            // during a stop: only what the stop's abort caused is shutdown_aborted.
            var callerGone = context.RequestAborted.IsCancellationRequested;
            context.Abort();
            ending = callerGone ? Ending.CallerGone : Ending.Stopped;
        }
        catch (Exception) when (audit.RecordedByStop)
        {
            // Section 7.4: the stop recorded the request as shutdown_aborted, which is sent no response.
            context.Abort();
            ending = Ending.Stopped;
        }
        catch (Exception)
        {
            // NFR-2: a fault anywhere else, the setup above included, is never an allow.
            ending = await FailAsync(context, audit.RequestId, StatusCodes.Status503ServiceUnavailable, _internalError);
        }
        finally
        {
            if (body is not null)
            {
                await body.DisposeAsync();
            }

            cancelRequest?.Dispose();
        }

        var duration = _timeProvider.GetElapsedTime(audit.Started);
        FinishAudit(audit, ending, duration);
        var outcome = new RequestOutcome
        {
            RequestId = audit.RequestId,
            SourceIp = request?.SourceIp,
            Decision = request?.Decision,
            Reason = ending.Reason,
            UpstreamStatus = request?.UpstreamStatus,
            Duration = duration,
            AuditDecision = audit.AllowQueued ? AuditEntries.Allow : AuditEntries.Deny,
            Issuer = audit.Caller?.Issuer,
            ResponseStatus = ResponseStatus(context, ending),
        };
        foreach (var sink in _outcomes)
        {
            try
            {
                sink.Record(outcome);
            }
            catch (Exception)
            {
                // The response has ended; a sink that fails takes nothing from it.
            }
        }

        RequestTracing.EndServerSpan(span, audit.Method ?? context.Request.Method, outcome);
    }

    // The gateway's own answer, the older system's passed on in full, or what had started when the caller went away.
    // A response the gateway aborted itself, such as one whose body failed after the older system's headers, has none:
    // the older system's status that had started was not the request's answer.
    private static int? ResponseStatus(HttpContext context, Ending ending)
    {
        try
        {
            if (ending.StatusCode is { } own)
            {
                return own;
            }

            return ending.Reason == RequestOutcome.Allowed || (ending.Reason is null && context.Response.HasStarted)
                ? context.Response.StatusCode
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Maps a forwarding failure to a reason of section 7.4, or to a null reason when the caller went away. The error is
    /// looked at before <paramref name="callerGone"/>: when a body fails after the response started, the forwarder closes
    /// the caller's connection itself, so the caller looks gone although the older system failed.
    /// </summary>
    internal static Failure Classify(ForwarderError error, Exception? exception, GatewayRequest request, bool callerGone)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.BodyTooLarge)
        {
            return new Failure(StatusCodes.Status413PayloadTooLarge, _bodyTooLarge, CloseConnection: false);
        }

        if (request.UpstreamTimedOut)
        {
            return new Failure(StatusCodes.Status504GatewayTimeout, _upstreamTimeout, CloseConnection: false);
        }

        return error switch
        {
            // RTE-17: the activity timeout cancels the read of a body that stalled after the headers. The 504 is never
            // written, because the connection is closed; the completion entry records upstream_timeout.
            ForwarderError.ResponseBodyDestination => exception is OperationCanceledException
                ? new Failure(StatusCodes.Status504GatewayTimeout, _upstreamTimeout, CloseConnection: request.UpstreamHeadersReceived)
                : new Failure(StatusCodes.Status502BadGateway, _upstreamError, CloseConnection: request.UpstreamHeadersReceived),

            ForwarderError.Request or ForwarderError.ResponseHeaders => new Failure(StatusCodes.Status502BadGateway, _upstreamError, CloseConnection: false),

            ForwarderError.RequestTimedOut => new Failure(StatusCodes.Status504GatewayTimeout, _upstreamTimeout, CloseConnection: false),

            // The outgoing request could not be built: a fault of the gateway's own (NFR-2).
            ForwarderError.RequestCreation => new Failure(StatusCodes.Status503ServiceUnavailable, _internalError, CloseConnection: false),

            ForwarderError.RequestCanceled or ForwarderError.RequestBodyCanceled or ForwarderError.ResponseBodyCanceled
                when callerGone => Failure.CallerGone,

            // Reading the caller's body failed (it went away, sent a malformed chunked body or fell below Kestrel's minimum
            // data rate), or writing the response to it did. Either way nothing more can be sent to it.
            ForwarderError.RequestBodyClient or ForwarderError.ResponseBodyClient => Failure.CallerGone,

            ForwarderError.ResponseBodyCanceled => new Failure(
                StatusCodes.Status502BadGateway, _upstreamError, CloseConnection: request.UpstreamHeadersReceived),

            _ => new Failure(StatusCodes.Status502BadGateway, _upstreamError, CloseConnection: false),
        };
    }

    private async Task<Ending> ProcessAsync(
        HttpContext context, GatewayRequest request, RequestAudit audit, ReplayableBodyStream body, CancellationToken cancellationToken)
    {
        var httpRequest = context.Request;

        // RTE-16: before any other check.
        if (UpgradeRequests.IsUpgrade(context))
        {
            return await DenyAsync(context, audit, StatusCodes.Status400BadRequest, _upgradeNotSupported);
        }

        var contentType = httpRequest.Headers[HeaderNames.ContentType];
        var soapAction = httpRequest.Headers[_soapActionHeader];
        var decisionRequest = new DecisionRequest
        {
            Host = httpRequest.Headers.Host.ToString(),
            Method = httpRequest.Method,
            Path = httpRequest.Path.Value ?? string.Empty,
            RawPathRejected = RawTargetCheck.IsRejected(context.Features.Get<IHttpRequestFeature>()?.RawTarget),
            ContentType = Joined(contentType),
            ContentTypeLines = contentType.Count,
            SoapAction = Joined(soapAction),
            SoapActionLines = soapAction.Count,
            Body = body,
        };
        var authenticator = new BearerCallerAuthenticator(_validator, httpRequest.Headers);
        var decision = await _engine.DecideAsync(decisionRequest, authenticator, cancellationToken);
        request.Decision = decision;
        audit.Decision = decision;
        audit.Caller = AuditCaller.For(decision, authenticator.Check);
        if (!decision.IsAllowed)
        {
            return await DenyAsync(context, audit, decision.StatusCode, decision.Reason, decision.Rule?.Id);
        }

        var route = decision.Route ?? throw new InvalidOperationException("An allow has no route.");

        // RTE-9: before anything is sent. The rules allowed the request, but the gateway refuses it, so its one decision
        // entry is this deny.
        if (httpRequest.ContentLength > route.MaxBodyBytes)
        {
            return await DenyAsync(context, audit, StatusCodes.Status413PayloadTooLarge, _bodyTooLarge);
        }

        // AUD-9: fail closed.
        switch (await RecordAllowAsync(audit, decision, cancellationToken))
        {
            case AllowEntry.NotWritten:
                return await RespondAsync(context, audit.RequestId, StatusCodes.Status503ServiceUnavailable, _auditUnavailable);
            case AllowEntry.Faulted:
                // NFR-2: the allow was not written, so this deny is the request's one decision entry where it can be.
                return await DenyAsync(context, audit, StatusCodes.Status503ServiceUnavailable, _internalError);
            case AllowEntry.Recorded:
                // The stop recorded this request as shutdown_aborted while it was deciding (OPS-3).
                context.Abort();
                return Ending.Stopped;
            default:
                // A stop that has given the requests in flight their time forwards nothing more (OPS-3).
                if (_inFlight.IsAborting)
                {
                    context.Abort();
                    return Ending.Stopped;
                }

                return await ForwardAsync(context, request, route, body);
        }
    }

    private async Task<Ending> ForwardAsync(HttpContext context, GatewayRequest request, RoutePolicy route, ReplayableBodyStream body)
    {
        var upstream = _upstreams.For(route);

        // OPS-3: a stop that has given the requests in flight their time cancels the call to the older system too.
        using var cancelUpstream = CancellationTokenSource.CreateLinkedTokenSource(_inFlight.Aborting);
        Task? cancelling = null;

        // RTE-9, RTE-18: the bytes the decision read go first, and all of the body counts against the route's limit.
        body.StartReplay();
        context.Request.Body = new BodyLimitStream(body, route.MaxBodyBytes, () =>
        {
            request.MarkBodyTooLarge();
            cancelling = cancelUpstream.CancelAsync();
        });

        var error = await _forwarder.SendAsync(
            context, upstream.DestinationPrefix, upstream.Invoker, upstream.RequestConfig, _transformer, cancelUpstream.Token);
        if (cancelling is not null)
        {
            await cancelling.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        if (error == ForwarderError.None && !request.BodyTooLarge)
        {
            return new Ending(RequestOutcome.Allowed);
        }

        var exception = context.Features.Get<IForwarderErrorFeature>()?.Exception;

        // Section 7.4: shutdown_aborted is recorded only; no response is sent. Only for a call the stop's abort cancelled:
        // an error of the older system's, or a caller that went away, keeps its own reason.
        if (!request.BodyTooLarge && !request.UpstreamTimedOut && _inFlight.IsAborting
            && !context.RequestAborted.IsCancellationRequested && IsCancellation(error, exception))
        {
            context.Abort();
            return Ending.Stopped;
        }

        var failure = Classify(error, exception, request, context.RequestAborted.IsCancellationRequested);
        if (failure.Reason is not { } reason)
        {
            context.Abort();
            return Ending.CallerGone;
        }

        // RTE-17, RTE-18: what has reached the caller cannot be taken back, so the connection is closed instead.
        if (context.Response.HasStarted || failure.CloseConnection)
        {
            context.Abort();
            return new Ending(reason);
        }

        return await FailAsync(context, request.RequestId, failure.StatusCode, reason);
    }

    private static bool IsCancellation(ForwarderError error, Exception? exception) =>
        (error is ForwarderError.RequestCanceled or ForwarderError.RequestBodyCanceled or ForwarderError.ResponseBodyCanceled)
        || exception is OperationCanceledException;

    private static string? Joined(StringValues values) =>
        values.Count switch
        {
            0 => null,
            1 => values[0],
            _ => string.Join(", ", values.ToArray()),
        };

    private static DecisionRecord Record(RequestAudit audit, bool isAllowed, string reason, string? ruleId) => new()
    {
        RequestId = audit.RequestId,
        TraceId = audit.TraceId,
        RouteId = audit.Decision?.Route?.Id,
        Method = audit.Method,
        Path = audit.Path,
        Operation = audit.Decision?.Operation,
        Caller = audit.Caller,
        SourceIp = audit.SourceIp,
        IsAllowed = isAllowed,
        Reason = reason,
        RuleId = ruleId,
    };

    // NFR-2: any fault in building or handing over the entry is a 503, never a forward. The request is HandingOver until
    // the writer has queued or refused its entry, and the stop leaves it alone meanwhile (OPS-3): it is Allowed, with a
    // completion to follow, only once its decision entry is ahead of anything handed over later.
    private async Task<AllowEntry> RecordAllowAsync(RequestAudit audit, Decision decision, CancellationToken cancellationToken)
    {
        if (!audit.TryBeginHandOver())
        {
            return AllowEntry.Recorded;
        }

        AllowHandOver handOver;
        try
        {
            handOver = _decisions.RecordAllow(Record(audit, isAllowed: true, decision.Reason, decision.Rule?.Id));
        }
        catch (Exception)
        {
            // Nothing was handed over, so the deny for the fault can still be the decision entry.
            audit.EndHandOver(AuditStage.Open);
            return AllowEntry.Faulted;
        }

        if (!handOver.Queued)
        {
            // Refused, so the result is there already.
            var refused = await ResultOfAsync(handOver.Result, CancellationToken.None);
            audit.EndHandOver(refused == AllowEntry.Faulted ? AuditStage.Open : AuditStage.Done);
            return refused;
        }

        audit.EndHandOver(AuditStage.Allowed);
        audit.AllowQueued = true;

        // Only the wait is cancelled: when the caller goes away during it, the entry may still be written, so a completion
        // follows.
        var result = await ResultOfAsync(handOver.Result, cancellationToken);
        if (result == AllowEntry.Written)
        {
            return result;
        }

        // Not written, so the decision entry is not an allow (TEL-2), even when the stop has recorded the request
        // meanwhile. No completion follows, and after a fault the deny for it is the decision entry; unless the stop
        // has recorded the request.
        audit.AllowQueued = false;
        if (!audit.EndAllow(result == AllowEntry.Faulted ? AuditStage.Open : AuditStage.Done))
        {
            return AllowEntry.Recorded;
        }

        return result;
    }

    // A cancellation of the wait by cancellationToken is thrown; any other exception is a fault.
    private static async Task<AllowEntry> ResultOfAsync(Task<DecisionEntryResult> result, CancellationToken cancellationToken)
    {
        DecisionEntryResult written;
        try
        {
            written = await result.WaitAsync(cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return AllowEntry.Faulted;
        }

        return written switch
        {
            DecisionEntryResult.Written => AllowEntry.Written,
            DecisionEntryResult.NotWritten => AllowEntry.NotWritten,

            // NFR-2: an entry the writer cannot hold is the gateway's own fault.
            _ => AllowEntry.Faulted,
        };
    }

    // A deny is a deny whatever happens to its entry.
    private void HandOverDeny(RequestAudit audit, string reason, string? ruleId)
    {
        try
        {
            _decisions.RecordDeny(Record(audit, isAllowed: false, reason, ruleId));
        }
        catch (Exception)
        {
            // The recorder reports what it could not write; the answer stands.
        }
    }

    // Section 4 step 7, after the response has ended: the completion entry of a forwarded request, or, when a fault or
    // the caller's going away came before any decision entry was handed over, a deny for it, so that no request goes
    // unrecorded. Nothing when the stop has recorded the request already (OPS-3).
    private void FinishAudit(RequestAudit audit, Ending ending, TimeSpan duration)
    {
        var reason = ending.Reason ?? CompletionReasons.ClientAborted;
        switch (audit.TakeLast())
        {
            case AuditStage.Open:
                HandOverDeny(audit, reason, ruleId: null);
                break;
            case AuditStage.Allowed:
                RecordCompletion(audit, reason, duration);
                break;
            default:
                break;
        }
    }

    // OPS-3: a request still in flight when gateway_stop is about to be written. One handing over its allow is left to
    // finish that itself: its entry is queued before gateway_stop, so its completion follows as usual, or is refused
    // once gateway_stop has been handed over, and it then has neither.
    private bool RecordShutdownAborted(RequestAudit audit)
    {
        if (audit.TryTakeFromStop(AuditStage.Open))
        {
            HandOverDeny(audit, CompletionReasons.ShutdownAborted, ruleId: null);
            return true;
        }

        if (audit.TryTakeFromStop(AuditStage.Allowed))
        {
            RecordCompletion(audit, CompletionReasons.ShutdownAborted, _timeProvider.GetElapsedTime(audit.Started));
            return true;
        }

        return false;
    }

    private void RecordCompletion(RequestAudit audit, string reason, TimeSpan duration)
    {
        try
        {
            _decisions.RecordCompletion(new CompletionRecord
            {
                RequestId = audit.RequestId,
                TraceId = audit.TraceId,
                RouteId = audit.Decision?.Route?.Id,
                Method = audit.Method,
                Path = audit.Path,
                Operation = audit.Decision?.Operation,
                UpstreamStatus = audit.Request?.UpstreamStatus,
                DurationMs = (long)duration.TotalMilliseconds,
                Reason = reason,
            });
        }
        catch (Exception)
        {
            // The response has ended; the recorder reports what it could not write.
        }
    }

    private async Task<Ending> DenyAsync(HttpContext context, RequestAudit audit, int statusCode, string reason, string? ruleId = null)
    {
        if (!audit.TryEndOpen())
        {
            // Section 7.4: the stop recorded the request as shutdown_aborted, which is sent no response (OPS-3).
            context.Abort();
            return Ending.Stopped;
        }

        HandOverDeny(audit, reason, ruleId);
        return await RespondAsync(context, audit.RequestId, statusCode, reason);
    }

    private static async Task<Ending> RespondAsync(HttpContext context, string requestId, int statusCode, string reason)
    {
        await GatewayError.WriteAsync(context, statusCode, reason, requestId);
        return new Ending(reason, statusCode);
    }

    private static async Task<Ending> FailAsync(HttpContext context, string requestId, int statusCode, string reason)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return new Ending(reason);
        }

        // The forwarder may have set a status or copied the older system's headers already.
        context.Response.Clear();
        try
        {
            await GatewayError.WriteAsync(context, statusCode, reason, requestId);
        }
        catch (Exception) when (context.RequestAborted.IsCancellationRequested)
        {
            context.Abort();
            return new Ending(reason);
        }

        return new Ending(reason, statusCode);
    }

    internal sealed record Failure(int StatusCode, string? Reason, bool CloseConnection)
    {
        public static Failure CallerGone { get; } = new(0, null, CloseConnection: true);
    }

    /// <param name="StatusCode">The status of the gateway's own answer, once it was written.</param>
    private sealed record Ending(string? Reason, int? StatusCode = null)
    {
        public static Ending CallerGone { get; } = new(Reason: null);

        /// <summary>OPS-3: still running when a stop's time for requests in flight was up.</summary>
        public static Ending Stopped { get; } = new(CompletionReasons.ShutdownAborted);
    }

    private enum AllowEntry
    {
        Written,
        NotWritten,
        Faulted,

        // The stop recorded the request before its allow could be handed over.
        Recorded,
    }

    private enum AuditStage
    {
        // No decision entry handed over yet.
        Open,

        // An allow being handed to the writer; the stop leaves the request alone until it is queued or refused.
        HandingOver,

        // An allow queued, written or still being written: a completion entry follows.
        Allowed,

        // The last entry handed over, or none is due.
        Done,
    }

    // What one request's audit entries are built from, filled in as the request goes on. The stage is changed atomically,
    // because the stop may record the request from another thread (OPS-3): whichever takes the last entry first hands it
    // over, so a request never has two decision or two completion entries. It goes back to Open only from an allow that
    // was not written because of a fault, so that the deny for the fault is the decision entry.
    private sealed class RequestAudit(GatewayPipeline pipeline, long started, string? generatedRequestId) : IInFlightRequest
    {
        // An AuditStage; Open to begin with.
        private int _stage;
        private volatile bool _recordedByStop;

        public long Started { get; } = started;

        /// <summary>Null when the generator failed (NFR-2).</summary>
        public string? GeneratedRequestId { get; } = generatedRequestId;

        public string RequestId => GeneratedRequestId ?? _fallbackRequestId;

        public string? TraceId { get; set; }

        public string? Method { get; set; }

        public string? Path { get; set; }

        public string? SourceIp { get; set; }

        public GatewayRequest? Request { get; set; }

        public Decision? Decision { get; set; }

        public AuditCaller? Caller { get; set; }

        /// <summary>
        /// The request's decision entry is an allow: one was handed to the writer and not refused (TEL-2). Set and read
        /// by the request only.
        /// </summary>
        public bool AllowQueued { get; set; }

        /// <summary>The stop handed over the request's last entry, as <c>shutdown_aborted</c>.</summary>
        public bool RecordedByStop => _recordedByStop;

        public bool TryBeginHandOver() => Move(AuditStage.Open, AuditStage.HandingOver);

        // Only the request moves a stage on from HandingOver, so this always succeeds.
        public void EndHandOver(AuditStage next)
        {
            _ = Move(AuditStage.HandingOver, next);
        }

        // The allow was not written: false when the stop has recorded the request meanwhile.
        public bool EndAllow(AuditStage next) => Move(AuditStage.Allowed, next);

        public bool TryEndOpen() => Move(AuditStage.Open, AuditStage.Done);

        public AuditStage TakeLast() => (AuditStage)Interlocked.Exchange(ref _stage, (int)AuditStage.Done);

        public bool TryTakeFromStop(AuditStage from)
        {
            if (!Move(from, AuditStage.Done))
            {
                return false;
            }

            _recordedByStop = true;
            return true;
        }

        public bool TryRecordShutdownAborted() => pipeline.RecordShutdownAborted(this);

        private bool Move(AuditStage from, AuditStage to) =>
            Interlocked.CompareExchange(ref _stage, (int)to, (int)from) == (int)from;
    }
}
