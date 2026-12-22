using System.Diagnostics.Metrics;
using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>Counts key refresh failures per issuer on one meter.</summary>
internal sealed class MetricRecorder : IDisposable
{
    private readonly MeterListener _listener = new();
    private readonly Dictionary<string, long> _failures = new(StringComparer.Ordinal);

    public MetricRecorder(Meter meter)
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (ReferenceEquals(instrument.Meter, meter) && instrument.Name == IssuerKeyMetrics.RefreshFailuresName)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == IssuerKeyMetrics.IssuerTag && tag.Value is string issuer)
                {
                    lock (_failures)
                    {
                        _failures[issuer] = _failures.GetValueOrDefault(issuer) + value;
                    }
                }
            }
        });
        _listener.Start();
    }

    public long RefreshFailures(string issuer)
    {
        lock (_failures)
        {
            return _failures.GetValueOrDefault(issuer);
        }
    }

    public void Dispose()
    {
        _listener.Dispose();
        GC.SuppressFinalize(this);
    }
}
