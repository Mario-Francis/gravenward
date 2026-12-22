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
/// Every main-port request (section 4): request ID, upgrade refusal, raw path check, decision, then forwarding of an
/// allowed request and mapping of upstream failures to the error shape. Nothing here is logged.
/// </summary>
internal sealed class GatewayPipeline
{
    private const string _upgradeNotSupported = "upgrade_not_supported";
    private const string _pathRejected = "path_rejected";
    private const string _bodyTooLarge = "body_too_large";
    private const string _upstreamError = "upstream_error";
    private const string _upstreamTimeout = "upstream_timeout";
    private const string _internalError = "internal_error";
    private const string _soapActionHeader = "SOAPAction";

    private readonly RequestIdGenerator _requestIds;
    private readonly DecisionEngine _engine;
    private readonly BearerTokenValidator _validator;
    private readonly GatewaySettings _settings;
    private readonly UpstreamClients _upstreams;
    private readonly IHttpForwarder _forwarder;
    private readonly GatewayTransformer _transformer;
    private readonly IRequestOutcomeSink _outcomes;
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
        ArgumentNullException.ThrowIfNull(timeProvider);
        _requestIds = requestIds;
        _engine = engine;
        _validator = validator;
        _settings = settings;
        _upstreams = upstreams;
        _forwarder = forwarder;
        _transformer = transformer;
        _outcomes = outcomes;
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

        // RTE-10: an X-Request-Id sent by the caller is never read, and one from the older system is replaced.
        var requestId = _requestIds.Next();
        context.Response.OnStarting(
            static state =>
            {
                var (response, id) = ((HttpResponse, string))state;
                response.Headers[RequestIdGenerator.HeaderName] = id;
                return Task.CompletedTask;
            },
            (context.Response, requestId));

        var request = new GatewayRequest(requestId, ForwardedHeaders.Compute(context, _settings));
        context.Features.Set(request);

        Ending ending;
        var body = new ReplayableBodyStream(context.Request.Body, _maxDecisionBodyBytes);
        try
        {
            ending = await ProcessAsync(context, request, body);
        }
        catch (Exception) when (context.RequestAborted.IsCancellationRequested)
        {
            context.Abort();
            ending = Ending.CallerGone;
        }
        catch (Exception)
        {
            // NFR-2: a fault anywhere else is never an allow.
            ending = await FailAsync(context, request, StatusCodes.Status503ServiceUnavailable, _internalError);
        }
        finally
        {
            await body.DisposeAsync();
        }

        _outcomes.Record(new RequestOutcome
        {
            RequestId = requestId,
            SourceIp = request.SourceIp,
            Decision = request.Decision,
            Reason = ending.Reason,
            UpstreamStatus = request.UpstreamStatus,
            Duration = _timeProvider.GetElapsedTime(started),
        });
    }

    /// <summary>Maps a forwarding failure to a reason of section 7.4, or to a null reason when the caller went away.</summary>
    internal static Failure Classify(ForwarderError error, Exception? exception, GatewayRequest request, bool callerGone)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.BodyTooLarge)
        {
            return new Failure(StatusCodes.Status413PayloadTooLarge, _bodyTooLarge, CloseConnection: false);
        }

        if (callerGone)
        {
            return Failure.CallerGone;
        }

        if (request.UpstreamTimedOut)
        {
            return new Failure(StatusCodes.Status504GatewayTimeout, _upstreamTimeout, CloseConnection: false);
        }

        return error switch
        {
            ForwarderError.RequestTimedOut => new Failure(StatusCodes.Status504GatewayTimeout, _upstreamTimeout, CloseConnection: false),

            // RTE-17: the activity timeout cancels the read of a body that stalled after the headers.
            ForwarderError.ResponseBodyDestination or ForwarderError.ResponseBodyCanceled => new Failure(
                StatusCodes.Status502BadGateway,
                exception is OperationCanceledException ? _upstreamTimeout : _upstreamError,
                CloseConnection: request.UpstreamHeadersReceived),

            // The caller stopped sending its body or reading the response.
            ForwarderError.RequestBodyClient or ForwarderError.ResponseBodyClient => Failure.CallerGone,

            // The outgoing request could not be built: a fault of the gateway's own (NFR-2).
            ForwarderError.RequestCreation => new Failure(StatusCodes.Status503ServiceUnavailable, _internalError, CloseConnection: false),

            _ => new Failure(StatusCodes.Status502BadGateway, _upstreamError, CloseConnection: false),
        };
    }

    private async Task<Ending> ProcessAsync(HttpContext context, GatewayRequest request, ReplayableBodyStream body)
    {
        var httpRequest = context.Request;

        // RTE-16: before any other check.
        if (UpgradeRequests.IsUpgrade(context))
        {
            return await DenyAsync(context, request, StatusCodes.Status400BadRequest, _upgradeNotSupported);
        }

        if (RawTargetCheck.IsRejected(context.Features.Get<IHttpRequestFeature>()?.RawTarget))
        {
            return await DenyAsync(context, request, StatusCodes.Status400BadRequest, _pathRejected);
        }

        var decisionRequest = new DecisionRequest
        {
            Host = httpRequest.Headers.Host.ToString(),
            Method = httpRequest.Method,
            Path = httpRequest.Path.Value ?? string.Empty,
            ContentType = Joined(httpRequest.Headers[HeaderNames.ContentType]),
            SoapAction = Joined(httpRequest.Headers[_soapActionHeader]),
            Body = body,
        };
        var authenticator = new BearerCallerAuthenticator(_validator, httpRequest.Headers);
        var decision = await _engine.DecideAsync(decisionRequest, authenticator, context.RequestAborted);
        request.Decision = decision;
        if (!decision.IsAllowed)
        {
            return await DenyAsync(context, request, decision.StatusCode, decision.Reason);
        }

        var route = decision.Route ?? throw new InvalidOperationException("An allow has no route.");

        // RTE-9: before anything is sent.
        if (httpRequest.ContentLength > route.MaxBodyBytes)
        {
            return await DenyAsync(context, request, StatusCodes.Status413PayloadTooLarge, _bodyTooLarge);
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

        return await FailAsync(context, request, failure.StatusCode, reason);
    }

    private static string? Joined(StringValues values) =>
        values.Count switch
        {
            0 => null,
            1 => values[0],
            _ => string.Join(", ", values.ToArray()),
        };

    private static async Task<Ending> DenyAsync(HttpContext context, GatewayRequest request, int statusCode, string reason)
    {
        await GatewayError.WriteAsync(context, statusCode, reason, request.RequestId);
        return new Ending(reason);
    }

    private static async Task<Ending> FailAsync(HttpContext context, GatewayRequest request, int statusCode, string reason)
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
            await GatewayError.WriteAsync(context, statusCode, reason, request.RequestId);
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
