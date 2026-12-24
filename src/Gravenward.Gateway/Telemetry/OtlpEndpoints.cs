using OpenTelemetry.Exporter;

namespace Gravenward.Gateway.Telemetry;

/// <summary>An OTLP signal, for its path under the base URL.</summary>
internal enum OtlpSignal
{
    Traces,
    Metrics,
    Logs,
}

/// <summary>
/// Section 8: one endpoint and protocol, <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> and <c>OTEL_EXPORTER_OTLP_PROTOCOL</c>,
/// carry anchors, traces, metrics and logs. Each exporter's options are made here with both set explicitly, so the
/// per-signal <c>OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_ENDPOINT</c> and <c>_PROTOCOL</c> variables, which the
/// gateway does not support, can send nothing elsewhere. <c>OTEL_EXPORTER_OTLP_HEADERS</c> and
/// <c>OTEL_EXPORTER_OTLP_TIMEOUT</c> are read by the SDK's own options as usual.
/// </summary>
internal static class OtlpEndpoints
{
    /// <summary>
    /// The exporter options for <paramref name="signal"/>. A protocol of null is section 8's default, gRPC, the SDK's
    /// own; it is set all the same, so that nothing but the gateway's settings chooses it.
    /// </summary>
    public static OtlpExporterOptions Options(Uri endpoint, OtlpExportProtocol? protocol, OtlpSignal signal)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var chosen = protocol ?? OtlpExportProtocol.Grpc;
        return new OtlpExporterOptions
        {
            Protocol = chosen,
            Endpoint = For(endpoint, chosen, signal),
        };
    }

    /// <summary>
    /// The OpenTelemetry specification makes <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> a base URL, to which OTLP/HTTP adds the
    /// signal's path (<c>v1/traces</c>, <c>v1/metrics</c>, <c>v1/logs</c>). The SDK adds it only to an endpoint it read
    /// itself, not to one set in its options, so it is added here; gRPC takes the base URL as it is.
    /// </summary>
    public static Uri For(Uri endpoint, OtlpExportProtocol protocol, OtlpSignal signal)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (protocol != OtlpExportProtocol.HttpProtobuf)
        {
            return endpoint;
        }

        var signalPath = signal switch
        {
            OtlpSignal.Traces => "v1/traces",
            OtlpSignal.Metrics => "v1/metrics",
            OtlpSignal.Logs => "v1/logs",
            _ => throw new ArgumentOutOfRangeException(nameof(signal), signal, "Not an OTLP signal."),
        };
        var builder = new UriBuilder(endpoint);
        var path = builder.Path.TrimEnd('/');
        builder.Path = path.EndsWith("/" + signalPath, StringComparison.Ordinal) ? path : path + "/" + signalPath;
        return builder.Uri;
    }
}
