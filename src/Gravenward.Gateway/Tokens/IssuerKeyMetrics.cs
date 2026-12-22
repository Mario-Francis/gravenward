using System.Diagnostics.Metrics;

namespace Gravenward.Gateway.Tokens;

/// <summary>TEL-2 issuer key refresh failures. Export is T16.</summary>
internal sealed class IssuerKeyMetrics
{
    public const string MeterName = "Gravenward.Gateway";
    public const string RefreshFailuresName = "gravenward.issuer.key_refresh.failures";
    public const string IssuerTag = "issuer";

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
