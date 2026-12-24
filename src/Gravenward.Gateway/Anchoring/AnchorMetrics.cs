using System.Diagnostics.Metrics;
using Gravenward.Gateway.Telemetry;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// TEL-2 anchor export failures (ANC-5), counted in anchor log records: those of a batch the exporter could not export,
/// and those dropped without an export (<see cref="DroppedAnchors"/>), on the gateway's meter (T16).
/// </summary>
internal sealed class AnchorMetrics
{
    public const string MeterName = GatewayTelemetry.Name;
    public const string ExportFailuresName = "gravenward.audit.anchor.export_failures";

    private readonly Counter<long> _exportFailures;
    private long _exportFailureCount;
    private long _droppedCount;

    public AnchorMetrics(Meter meter)
    {
        ArgumentNullException.ThrowIfNull(meter);
        _exportFailures = meter.CreateCounter<long>(
            ExportFailuresName,
            unit: "{anchor}",
            description:
                "Anchor log records that were not exported: their export failed, or they were dropped (ANC-5).");
    }

    /// <summary>Anchors not exported since the gateway started, <see cref="DroppedAnchors"/> included.</summary>
    public long ExportFailures => Interlocked.Read(ref _exportFailureCount);

    /// <summary>
    /// Anchors dropped since the gateway started: refused because the export queue was full, or still queued when the
    /// stop's export ended.
    /// </summary>
    public long DroppedAnchors => Interlocked.Read(ref _droppedCount);

    public void RecordExportFailure(long anchors)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(anchors);
        Interlocked.Add(ref _exportFailureCount, anchors);
        _exportFailures.Add(anchors);
    }

    public void RecordDropped(long anchors)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(anchors);
        Interlocked.Add(ref _droppedCount, anchors);
        RecordExportFailure(anchors);
    }
}
