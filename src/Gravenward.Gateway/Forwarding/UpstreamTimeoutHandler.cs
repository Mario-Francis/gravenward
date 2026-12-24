using System.Diagnostics;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;

namespace Gravenward.Gateway.Forwarding;

/// <summary>
/// RTE-8, RTE-17: sending the request and receiving the response headers must finish within the route's timeout in total.
/// The forwarder reads responses with <see cref="HttpCompletionOption.ResponseHeadersRead"/>, so the inner send ends
/// when the headers arrive; a stalled body after that is the forwarder's activity timeout. The same span of time is the
/// upstream duration metric (TEL-2) and the client span of the call (TEL-1), which also sets the outgoing
/// <c>traceparent</c>.
/// </summary>
internal sealed class UpstreamTimeoutHandler : DelegatingHandler
{
    private readonly TimeSpan _timeout;
    private readonly string _routeId;
    private readonly Uri _upstream;
    private readonly GatewayMetrics? _metrics;

    /// <param name="metrics">Null records no upstream durations.</param>
    public UpstreamTimeoutHandler(HttpMessageHandler innerHandler, RoutePolicy route, GatewayMetrics? metrics)
        : base(innerHandler)
    {
        ArgumentNullException.ThrowIfNull(route);
        _timeout = TimeSpan.FromSeconds(route.TimeoutSeconds);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_timeout, TimeSpan.Zero, nameof(route));
        _routeId = route.Id;
        _upstream = route.Upstream;
        _metrics = metrics;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        request.Options.TryGetValue(GatewayRequest.OptionsKey, out var gatewayRequest);

        var span = RequestTracing.StartClientSpan(request, gatewayRequest, _routeId, _upstream);
        var started = Stopwatch.GetTimestamp();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        HttpResponseMessage response;
        try
        {
            response = await base.SendAsync(request, deadline.Token);
        }
        catch (Exception ex) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            End(span, started, GatewayMetrics.UpstreamTimeout, statusCode: null);

            // Marked so the pipeline answers 504 whatever the forwarder makes of the cancellation.
            gatewayRequest?.MarkUpstreamTimedOut();
            throw new TaskCanceledException("The older system did not send response headers in time.", new TimeoutException(null, ex));
        }
        catch (Exception)
        {
            // The caller went away, a stop aborted the call, or the body passed its limit; otherwise the call failed.
            var outcome = cancellationToken.IsCancellationRequested
                ? GatewayMetrics.UpstreamCanceled
                : GatewayMetrics.UpstreamError;
            End(span, started, outcome, statusCode: null);
            throw;
        }

        End(span, started, GatewayMetrics.UpstreamResponse, (int)response.StatusCode);
        gatewayRequest?.MarkUpstreamHeadersReceived();
        return response;
    }

    private void End(Activity? span, long started, string outcome, int? statusCode)
    {
        try
        {
            _metrics?.RecordUpstream(_routeId, outcome, Stopwatch.GetElapsedTime(started));
        }
        catch (Exception)
        {
            // A metric never fails a request.
        }

        RequestTracing.EndClientSpan(span, outcome, statusCode);
    }
}
