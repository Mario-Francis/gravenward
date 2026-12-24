using OpenTelemetry;
using OpenTelemetry.Logs;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// Puts the exporter that <see cref="CountingLogExporter"/> wraps into the logger provider, and exports nothing itself.
/// The OTLP exporter takes the resource (<c>service.name</c>, <c>service.version</c>) from the provider that holds it,
/// which is only set for an exporter of a processor added to the provider; without this the anchors would go out with
/// an empty resource. It also disposes the exporter with the provider.
/// </summary>
internal sealed class ExporterParent(BaseExporter<LogRecord> exporter) : BaseExportProcessor<LogRecord>(exporter)
{
    protected override void OnExport(LogRecord data)
    {
        // The counting exporter's own processor exports every record.
    }
}
