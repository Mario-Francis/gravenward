using System.Diagnostics.Metrics;
using Gravenward.Gateway.Telemetry;

namespace Gravenward.Gateway.Tokens;

/// <summary>TEL-2 issuer key refresh failures, by the issuer's policy name, on the gateway's meter.</summary>
internal sealed class IssuerKeyMetrics
{
    public const string MeterName = GatewayTelemetry.Name;
    public const string RefreshFailuresName = "gravenward.issuer.key_refresh.failures";
    public const string IssuerTag = GatewayTelemetry.IssuerAttribute;

    private readonly Counter<long> _refreshFailures;

    public IssuerKeyMetrics(Meter meter)
    {
        ArgumentNullException.ThrowIfNull(meter);
        _refreshFailures = meter.CreateCounter<long>(
            RefreshFailuresName,
            unit: "{failure}",
            description: "Discovery document or key refreshes that failed after the issuer had loaded once (OPS-6).");
    }

    public void RecordRefreshFailure(string issuerName) =>
        _refreshFailures.Add(1, new KeyValuePair<string, object?>(IssuerTag, issuerName));
}
