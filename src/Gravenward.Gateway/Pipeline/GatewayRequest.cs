using System.Diagnostics;
using System.Net;
using Gravenward.Core.Decisions;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// What the gateway knows about one main-port request, kept on <see cref="HttpContext.Features"/> and on the outgoing
/// request's options. The upstream handler and the body limit set their flags from other threads.
/// </summary>
internal sealed class GatewayRequest
{
    private volatile bool _upstreamTimedOut;
    private volatile bool _upstreamHeadersReceived;
    private volatile bool _bodyTooLarge;
    private volatile int _upstreamStatus;

    public GatewayRequest(string requestId, ForwardedValues forwarded)
    {
        ArgumentException.ThrowIfNullOrEmpty(requestId);
        ArgumentNullException.ThrowIfNull(forwarded);
        RequestId = requestId;
        Forwarded = forwarded;
    }

    public static HttpRequestOptionsKey<GatewayRequest> OptionsKey { get; } = new("Gravenward.GatewayRequest");

    /// <summary>RTE-10.</summary>
    public string RequestId { get; }

    /// <summary>RTE-6, RTE-19: the forwarded headers to send and <see cref="SourceIp"/>.</summary>
    public ForwardedValues Forwarded { get; }

    /// <summary>The audit log's <c>source_ip</c>; null only when the peer address is unknown.</summary>
    public IPAddress? SourceIp => Forwarded.SourceIp;

    /// <summary>Null until the decision engine has run.</summary>
    public Decision? Decision { get; set; }

    /// <summary>
    /// TEL-1: the request's span, the parent of the call to the older system; null when tracing is off.
    /// </summary>
    public Activity? ServerSpan { get; init; }

    /// <summary>
    /// TEL-1: the caller sent a valid <c>traceparent</c>, so its <c>tracestate</c> goes on to the older system with the
    /// gateway's own <c>traceparent</c>.
    /// </summary>
    public bool TraceParentValid { get; init; }

    /// <summary>RTE-17: the request was sent but no response headers came back within the route's timeout.</summary>
    public bool UpstreamTimedOut => _upstreamTimedOut;

    /// <summary>RTE-17: the older system's response headers arrived, so a later failure closes the connection.</summary>
    public bool UpstreamHeadersReceived => _upstreamHeadersReceived;

    /// <summary>RTE-18: the request body passed the route's limit while it was being forwarded.</summary>
    public bool BodyTooLarge => _bodyTooLarge;

    /// <summary>The older system's status code (the completion entry's <c>upstream_status</c>), once its headers arrived.</summary>
    public int? UpstreamStatus => _upstreamStatus == 0 ? null : _upstreamStatus;

    public void MarkUpstreamTimedOut() => _upstreamTimedOut = true;

    public void MarkUpstreamHeadersReceived() => _upstreamHeadersReceived = true;

    public void MarkBodyTooLarge() => _bodyTooLarge = true;

    public void RecordUpstreamStatus(int statusCode)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(statusCode, 100);
        _upstreamStatus = statusCode;
    }
}
