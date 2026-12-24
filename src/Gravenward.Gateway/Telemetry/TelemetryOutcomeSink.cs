using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Telemetry;

/// <summary>TEL-2: counts each main-port request by route, decision and reason, and records its duration.</summary>
internal sealed class TelemetryOutcomeSink(GatewayMetrics metrics) : IRequestOutcomeSink
{
    public void Record(RequestOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        // A caller that went away has no reason of its own; the audit log records it as client_aborted (section 7.4).
        metrics.RecordRequest(
            outcome.Decision?.Route?.Id,
            outcome.AuditDecision,
            outcome.Reason ?? CompletionReasons.ClientAborted,
            outcome.Duration);
    }
}
