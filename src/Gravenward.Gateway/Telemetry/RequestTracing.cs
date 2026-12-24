using System.Diagnostics;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-1: one server span per main-port request and one client span around its call to the older system, on
/// <see cref="GatewayTelemetry.ActivitySource"/>. The server span continues the caller's trace only when its
/// <c>traceparent</c> is valid by the audit log's own check (<see cref="TraceParent"/>), and starts a new one
/// otherwise; the older system is sent the gateway's <c>traceparent</c>, naming the client span, and the caller's
/// <c>tracestate</c> only with a valid <c>traceparent</c>. With no listener on the source (export off) no span is made
/// and the caller's headers pass through as they came. Nothing here ever fails a request.
/// </summary>
internal static class RequestTracing
{
    // Section 7.4: the reasons whose status is 5xx, all of them failures of the gateway or of its call to the older
    // system. An older system's own 5xx passed on in full is "allowed", and is not marked as an error.
    private static readonly HashSet<string> _gatewayFailures = new(StringComparer.Ordinal)
    {
        "upstream_error",
        "upstream_timeout",
        "audit_unavailable",
        "issuer_unavailable",
        "internal_error",
    };

    /// <summary>
    /// Starts the server span. <see cref="Activity.Current"/> is cleared first, so that the hosting layer's own
    /// activity, which it parents on a lenient reading of <c>traceparent</c>, never becomes the parent.
    /// </summary>
    public static Activity? StartServerSpan(string? method, IncomingTrace? incoming)
    {
        try
        {
            Activity.Current = null;
            return GatewayTelemetry.ActivitySource.StartActivity(
                GatewayTelemetry.NormalizedMethod(method),
                ActivityKind.Server,
                incoming?.Context ?? default);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Names the span after the route and gives it the request's outcome, then ends it. Its status is Error when the
    /// request ended with a reason of status 5xx (section 7.4), whether or not that answer could still be sent.
    /// </summary>
    public static void EndServerSpan(Activity? span, string? method, RequestOutcome outcome)
    {
        if (span is null)
        {
            return;
        }

        try
        {
            var normalized = GatewayTelemetry.NormalizedMethod(method);
            var routeId = outcome.Decision?.Route?.Id;
            span.DisplayName = routeId is null ? normalized : normalized + " " + routeId;
            if (span.IsAllDataRequested)
            {
                var reason = outcome.Reason ?? CompletionReasons.ClientAborted;
                span.SetTag(GatewayTelemetry.HttpRequestMethodAttribute, normalized);
                if (outcome.ResponseStatus is { } status)
                {
                    span.SetTag(GatewayTelemetry.HttpResponseStatusCodeAttribute, status);
                }

                span.SetTag(GatewayTelemetry.RequestIdAttribute, outcome.RequestId);
                span.SetTag(GatewayTelemetry.RouteIdAttribute, routeId);
                span.SetTag(GatewayTelemetry.DecisionAttribute, outcome.AuditDecision);
                span.SetTag(GatewayTelemetry.ReasonAttribute, reason);
                span.SetTag(GatewayTelemetry.RuleIdAttribute, outcome.Decision?.Rule?.Id);
                span.SetTag(GatewayTelemetry.IssuerAttribute, outcome.Issuer);
                span.SetTag(GatewayTelemetry.SoapOperationAttribute, outcome.Decision?.Operation);
                if (_gatewayFailures.Contains(reason))
                {
                    span.SetStatus(ActivityStatusCode.Error, reason);
                }
            }
        }
        catch (Exception)
        {
            // Telemetry never fails a request.
        }
        finally
        {
            span.Dispose();
        }
    }

    /// <summary>
    /// Starts the client span of a call to the older system at <paramref name="upstream"/>, a child of the request's
    /// server span, and sets the outgoing <c>traceparent</c> to it. Null, with the headers left as they are, when the
    /// request has no server span. The span names the upstream by the policy's host, port and scheme, never its URL.
    /// </summary>
    public static Activity? StartClientSpan(
        HttpRequestMessage request, GatewayRequest? gatewayRequest, string routeId, Uri upstream)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (gatewayRequest?.ServerSpan is not { } server)
        {
            return null;
        }

        Activity? span = null;
        try
        {
            var method = GatewayTelemetry.NormalizedMethod(request.Method.Method);
            span = GatewayTelemetry.ActivitySource.StartActivity(
                method + " " + routeId, ActivityKind.Client, server.Context);
            if (span is null)
            {
                return null;
            }

            if (span.IsAllDataRequested)
            {
                span.SetTag(GatewayTelemetry.HttpRequestMethodAttribute, method);
                span.SetTag(GatewayTelemetry.ServerAddressAttribute, upstream.Host);
                span.SetTag(GatewayTelemetry.ServerPortAttribute, upstream.Port);
                span.SetTag(GatewayTelemetry.UrlSchemeAttribute, upstream.Scheme);
                span.SetTag(GatewayTelemetry.RouteIdAttribute, routeId);
            }

            var flags = span.ActivityTraceFlags.HasFlag(ActivityTraceFlags.Recorded) ? "01" : "00";
            var headers = request.Headers;
            headers.Remove(TraceParent.HeaderName);
            headers.TryAddWithoutValidation(
                TraceParent.HeaderName, $"00-{span.TraceId.ToHexString()}-{span.SpanId.ToHexString()}-{flags}");
            if (!gatewayRequest.TraceParentValid)
            {
                headers.Remove(TraceParent.StateHeaderName);
            }

            return span;
        }
        catch (Exception)
        {
            span?.Dispose();
            return null;
        }
    }

    /// <summary>
    /// Ends the client span with the older system's status code, or, for <paramref name="outcome"/>
    /// <see cref="GatewayMetrics.UpstreamTimeout"/> or <see cref="GatewayMetrics.UpstreamError"/>, as an error.
    /// </summary>
    public static void EndClientSpan(Activity? span, string outcome, int? statusCode)
    {
        if (span is null)
        {
            return;
        }

        try
        {
            if (span.IsAllDataRequested)
            {
                if (statusCode is { } status)
                {
                    span.SetTag(GatewayTelemetry.HttpResponseStatusCodeAttribute, status);
                }

                if (outcome is GatewayMetrics.UpstreamTimeout or GatewayMetrics.UpstreamError)
                {
                    span.SetTag(GatewayTelemetry.ErrorTypeAttribute, outcome);
                    span.SetStatus(ActivityStatusCode.Error, outcome);
                }
            }
        }
        catch (Exception)
        {
            // Telemetry never fails a request.
        }
        finally
        {
            span.Dispose();
        }
    }
}
