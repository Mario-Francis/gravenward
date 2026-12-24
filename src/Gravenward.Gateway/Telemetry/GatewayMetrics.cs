using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-2 on the meter <see cref="GatewayTelemetry.Name"/>: requests by route, decision and reason, request and upstream
/// durations, and the audit writer's write durations and failures. Durations are in seconds, with the bucket
/// boundaries of <see cref="DurationBuckets"/>. The audit queue, free disk space and dropped denies are observed by
/// <see cref="AuditTelemetry"/>; anchor export failures and issuer key refresh failures have meters of their own
/// classes, under the same name.
/// </summary>
internal sealed class GatewayMetrics : IAuditWriterMetrics
{
    public const string RequestsName = "gravenward.requests";
    public const string RequestDurationName = "gravenward.request.duration";
    public const string UpstreamDurationName = "gravenward.upstream.duration";
    public const string AuditWriteDurationName = "gravenward.audit.write.duration";
    public const string AuditWriteFailuresName = "gravenward.audit.write.failures";

    /// <summary>The values of <see cref="GatewayTelemetry.UpstreamOutcomeAttribute"/>.</summary>
    public const string UpstreamResponse = "response";
    public const string UpstreamTimeout = "timeout";
    public const string UpstreamError = "error";
    public const string UpstreamCanceled = "canceled";

    // From half a millisecond, for the gateway's own work, to two minutes, past the longest route timeout most policies
    // set.
    private static readonly double[] _durationBuckets =
        [0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120];

    private readonly Counter<long> _requests;
    private readonly Histogram<double> _requestDuration;
    private readonly Histogram<double> _upstreamDuration;
    private readonly Histogram<double> _auditWriteDuration;
    private readonly Counter<long> _auditWriteFailures;

    public GatewayMetrics(Meter meter)
    {
        ArgumentNullException.ThrowIfNull(meter);
        Meter = meter;
        var advice = new InstrumentAdvice<double> { HistogramBucketBoundaries = _durationBuckets };
        _requests = meter.CreateCounter<long>(
            RequestsName,
            unit: "{request}",
            description: "Main-port requests, by route, decision and reason (section 7.4).");
        _requestDuration = meter.CreateHistogram<double>(
            RequestDurationName,
            unit: "s",
            description: "Time from a main-port request's arrival to the end of its response.",
            tags: null,
            advice: advice);
        _upstreamDuration = meter.CreateHistogram<double>(
            UpstreamDurationName,
            unit: "s",
            description: "Time from sending a request to the older system to receiving its response headers (RTE-17).",
            tags: null,
            advice: advice);
        _auditWriteDuration = meter.CreateHistogram<double>(
            AuditWriteDurationName,
            unit: "s",
            description: "Time to write one batch of audit entries, or to force the audit log to disk (AUD-10).",
            tags: null,
            advice: advice);
        _auditWriteFailures = meter.CreateCounter<long>(
            AuditWriteFailuresName,
            unit: "{failure}",
            description: "Audit writes, syncs, rotations, write checks and recoveries that failed (AUD-9).");
    }

    /// <summary>The bucket boundaries, in seconds, of every duration histogram.</summary>
    public static IReadOnlyList<double> DurationBuckets => _durationBuckets;

    public Meter Meter { get; }

    /// <summary>
    /// One main-port request. <paramref name="routeId"/> is left out when no route was chosen;
    /// <paramref name="decision"/> is the decision entry's <c>allow</c> or <c>deny</c>; <paramref name="reason"/> a
    /// code of section 7.4.
    /// </summary>
    public void RecordRequest(string? routeId, string decision, string reason, TimeSpan duration)
    {
        var routeTag = new KeyValuePair<string, object?>(GatewayTelemetry.RouteIdAttribute, routeId);
        var decisionTag = new KeyValuePair<string, object?>(GatewayTelemetry.DecisionAttribute, decision);
        var reasonTag = new KeyValuePair<string, object?>(GatewayTelemetry.ReasonAttribute, reason);
        if (routeId is null)
        {
            _requests.Add(1, decisionTag, reasonTag);
            _requestDuration.Record(duration.TotalSeconds, decisionTag);
        }
        else
        {
            _requests.Add(1, routeTag, decisionTag, reasonTag);
            _requestDuration.Record(duration.TotalSeconds, routeTag, decisionTag);
        }
    }

    /// <summary>One call to the older system, from sending to its response headers or its end without them.</summary>
    public void RecordUpstream(string routeId, string outcome, TimeSpan duration) =>
        _upstreamDuration.Record(
            duration.TotalSeconds,
            new KeyValuePair<string, object?>(GatewayTelemetry.RouteIdAttribute, routeId),
            new KeyValuePair<string, object?>(GatewayTelemetry.UpstreamOutcomeAttribute, outcome));

    public void RecordDuration(AuditOperation operation, TimeSpan duration) =>
        _auditWriteDuration.Record(duration.TotalSeconds, OperationTag(operation));

    public void RecordFailure(AuditOperation operation) => _auditWriteFailures.Add(1, OperationTag(operation));

    /// <summary>The value of <see cref="GatewayTelemetry.AuditOperationAttribute"/>.</summary>
    public static string OperationName(AuditOperation operation) => operation switch
    {
        AuditOperation.Write => "write",
        AuditOperation.Sync => "sync",
        AuditOperation.Rotate => "rotate",
        AuditOperation.WriteCheck => "write_check",
        AuditOperation.Recover => "recover",
        _ => throw new ArgumentOutOfRangeException(nameof(operation), operation, "Not an audit operation."),
    };

    private static KeyValuePair<string, object?> OperationTag(AuditOperation operation) =>
        new(GatewayTelemetry.AuditOperationAttribute, OperationName(operation));
}
