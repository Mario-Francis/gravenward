using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// Every main-port request (section 4): request ID, upgrade refusal, decision, decision entry, then forwarding of an
/// allowed request and mapping of upstream failures to the error shape. Nothing here is logged.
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
    private readonly IRequestOutcomeSink _outcomes;
    private readonly IDecisionRecorder _decisions;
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
        IRequestOutcomeSink outcomes,
        IDecisionRecorder decisions,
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
        ArgumentNullException.ThrowIfNull(timeProvider);
        _requestIds = requestIds;
        _engine = engine;
        _validator = validator;
        _settings = settings;
        _upstreams = upstreams;
        _forwarder = forwarder;
        _transformer = transformer;
        _outcomes = outcomes;
        _decisions = decisions;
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
        var requestId = _fallbackRequestId;
        GatewayRequest? request = null;
        ReplayableBodyStream? body = null;
        Ending ending;
        try
        {
            // RTE-10: an X-Request-Id sent by the caller is never read, and one from the older system is replaced.
            requestId = _requestIds.Next();
            context.Response.OnStarting(
                static state =>
                {
                    var (response, id) = ((HttpResponse, string))state;
                    response.Headers[RequestIdGenerator.HeaderName] = id;
                    return Task.CompletedTask;
                },
                (context.Response, requestId));

            request = new GatewayRequest(requestId, ForwardedHeaders.Compute(context, _settings));
            context.Features.Set(request);
            body = new ReplayableBodyStream(context.Request.Body, _maxDecisionBodyBytes);
            ending = await ProcessAsync(context, request, body);
        }
        catch (Exception) when (context.RequestAborted.IsCancellationRequested)
        {
            context.Abort();
            ending = Ending.CallerGone;
        }
        catch (Exception)
        {
            // NFR-2: a fault anywhere else, the setup above included, is never an allow.
            ending = await FailAsync(context, requestId, StatusCodes.Status503ServiceUnavailable, _internalError);
        }
        finally
        {
            if (body is not null)
            {
                await body.DisposeAsync();
            }
        }

        _outcomes.Record(new RequestOutcome
        {
            RequestId = requestId,
            SourceIp = request?.SourceIp,
            Decision = request?.Decision,
            Reason = ending.Reason,
            UpstreamStatus = request?.UpstreamStatus,
            Duration = _timeProvider.GetElapsedTime(started),
        });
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

    private async Task<Ending> ProcessAsync(HttpContext context, GatewayRequest request, ReplayableBodyStream body)
    {
        var httpRequest = context.Request;

        // RTE-16: before any other check.
        if (UpgradeRequests.IsUpgrade(context))
        {
            return await DenyAsync(context, request.RequestId, StatusCodes.Status400BadRequest, _upgradeNotSupported);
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
        var decision = await _engine.DecideAsync(decisionRequest, authenticator, context.RequestAborted);
        request.Decision = decision;

        var recorded = await TryRecordAsync(request, decision, context.RequestAborted);
        if (!decision.IsAllowed)
        {
            return await DenyAsync(context, request.RequestId, decision.StatusCode, decision.Reason);
        }

        // AUD-9: fail closed.
        if (!recorded)
        {
            return await DenyAsync(context, request.RequestId, StatusCodes.Status503ServiceUnavailable, _auditUnavailable);
        }

        var route = decision.Route ?? throw new InvalidOperationException("An allow has no route.");

        // RTE-9: before anything is sent.
        if (httpRequest.ContentLength > route.MaxBodyBytes)
        {
            return await DenyAsync(context, request.RequestId, StatusCodes.Status413PayloadTooLarge, _bodyTooLarge);
        }

        return await ForwardAsync(context, request, route, body);
    }

    private async Task<Ending> ForwardAsync(HttpContext context, GatewayRequest request, RoutePolicy route, ReplayableBodyStream body)
    {
        var upstream = _upstreams.For(route);
        using var cancelUpstream = new CancellationTokenSource();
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

    private static string? Joined(StringValues values) =>
        values.Count switch
        {
            0 => null,
            1 => values[0],
            _ => string.Join(", ", values.ToArray()),
        };

    private async Task<bool> TryRecordAsync(GatewayRequest request, Decision decision, CancellationToken cancellationToken)
    {
        try
        {
            return await _decisions.TryRecordAsync(request, decision, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    private static async Task<Ending> DenyAsync(HttpContext context, string requestId, int statusCode, string reason)
    {
        await GatewayError.WriteAsync(context, statusCode, reason, requestId);
        return new Ending(reason);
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
        }

        return new Ending(reason);
    }

    internal sealed record Failure(int StatusCode, string? Reason, bool CloseConnection)
    {
        public static Failure CallerGone { get; } = new(0, null, CloseConnection: true);
    }

    private sealed record Ending(string? Reason)
    {
        public static Ending CallerGone { get; } = new(Reason: null);
    }
}
