using Gravenward.Core;
using Gravenward.Gateway.Anchoring;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-1 to TEL-4: the OpenTelemetry providers that export traces, metrics and operating logs over OTLP to the one
/// endpoint of section 8, built only when export is on (<see cref="GatewaySettings.ExportEndpoint"/>); with
/// <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> not set or <c>OTEL_SDK_DISABLED=true</c> there are none, and nothing listens to
/// the gateway's spans. The providers are built with the SDK's plain builders and exporters whose options are set here
/// (<see cref="OtlpEndpoints"/>), never from the host's configuration. They take only the gateway's own source and
/// meter and the runtime's meter: no ASP.NET Core or HttpClient instrumentation. Logs go to a logger factory of their
/// own, which the host's logging forwards to (<see cref="LoggerProvider"/>), so that the host's filters decide what
/// goes, for the console and OTLP alike.
/// </summary>
internal sealed class TelemetryExport : IDisposable
{
    /// <summary>The SDK's default metric export interval, 60 s.</summary>
    public const int DefaultMetricExportIntervalMilliseconds = 60_000;

    public const int DefaultMetricExportTimeoutMilliseconds = 30_000;

    private readonly TracerProvider? _traces;
    private readonly MeterProvider? _metrics;
    private readonly ILoggerFactory? _logs;
    private readonly BatchLogRecordExportProcessor? _logExport;
    private int _disposed;

    private TelemetryExport()
    {
    }

    private TelemetryExport(Uri endpoint, OtlpExportProtocol? protocol)
    {
        var resource = Resource();
        _traces = Sdk.CreateTracerProviderBuilder()
            .SetResourceBuilder(resource)
            .AddSource(GatewayTelemetry.Name)
            .SetSampler(new ParentBasedSampler(new AlwaysOnSampler()))
            .AddProcessor(new BatchActivityExportProcessor(
                new OtlpTraceExporter(OtlpEndpoints.Options(endpoint, protocol, OtlpSignal.Traces))))
            .Build();

        // OTEL_METRIC_EXPORT_INTERVAL and OTEL_METRIC_EXPORT_TIMEOUT are read by the options' constructor; the SDK's
        // own defaults otherwise.
        var reader = new PeriodicExportingMetricReaderOptions();
        _metrics = Sdk.CreateMeterProviderBuilder()
            .SetResourceBuilder(resource)
            .AddMeter(GatewayTelemetry.Name, GatewayTelemetry.RuntimeMeterName)
            .AddReader(new PeriodicExportingMetricReader(
                new OtlpMetricExporter(OtlpEndpoints.Options(endpoint, protocol, OtlpSignal.Metrics)),
                reader.ExportIntervalMilliseconds ?? DefaultMetricExportIntervalMilliseconds,
                reader.ExportTimeoutMilliseconds ?? DefaultMetricExportTimeoutMilliseconds))
            .Build();

        var logExport = new BatchLogRecordExportProcessor(
            new OtlpLogExporter(OtlpEndpoints.Options(endpoint, protocol, OtlpSignal.Logs)));
        _logExport = logExport;
        _logs = LoggerFactory.Create(logging =>
        {
            // The host's filters have chosen already.
            logging.SetMinimumLevel(LogLevel.Trace);
            logging.AddOpenTelemetry(options =>
            {
                options.IncludeFormattedMessage = true;
                options.IncludeScopes = false;
                options.SetResourceBuilder(resource);
                options.AddProcessor(new ExceptionTypeOnlyProcessor());
                options.AddProcessor(logExport);
            });
        });
        LoggerProvider = new ForwardingLoggerProvider(_logs);
    }

    /// <summary>No export: no providers.</summary>
    public static TelemetryExport Off { get; } = new();

    /// <summary>Whether the providers exist.</summary>
    public bool IsOn => _traces is not null;

    /// <summary>For the host's logging: hands each record to the OTLP logs; null when export is off.</summary>
    public ILoggerProvider? LoggerProvider { get; }

    /// <summary>The providers for <paramref name="settings"/>, or <see cref="Off"/> when export is off.</summary>
    public static TelemetryExport Create(GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return settings.ExportEndpoint is { } endpoint ? new TelemetryExport(endpoint, settings.OtlpProtocol) : Off;
    }

    /// <summary>
    /// The <c>service.instance.id</c> of every export from this process. The SDK would make a new one at each
    /// <c>AddService</c>, which would give the traces, metrics, logs and anchors of one gateway different instances.
    /// </summary>
    internal static string ServiceInstanceId { get; } = Guid.NewGuid().ToString();

    /// <summary>
    /// The resource of every export, anchors included: <c>service.name</c> <c>gravenward</c>, the gateway's version
    /// and the process's one <see cref="ServiceInstanceId"/>.
    /// </summary>
    public static ResourceBuilder Resource() =>
        ResourceBuilder.CreateDefault().AddService(
            AnchorExport.ServiceName,
            serviceVersion: BuildInfo.Version,
            autoGenerateServiceInstanceId: false,
            serviceInstanceId: ServiceInstanceId);

    /// <summary>
    /// OPS-3: exports what is left of the traces, the metrics' last values and the logs, the three at once, and stops
    /// the providers, waiting at most <paramref name="timeout"/> in all. False when an export did not end in time.
    /// </summary>
    public async Task<bool> ShutdownAsync(TimeSpan timeout)
    {
        if (!IsOn)
        {
            return true;
        }

        var milliseconds = (int)timeout.TotalMilliseconds;

        // Each Shutdown blocks its thread until its export ends or its time is up.
        var shutdowns = Task.WhenAll(
            Task.Run(() => _traces?.Shutdown(milliseconds) ?? true),
            Task.Run(() => _metrics?.Shutdown(milliseconds) ?? true),
            Task.Run(() => _logExport?.Shutdown(milliseconds) ?? true));
        try
        {
            var ended = await shutdowns.WaitAsync(timeout + TimeSpan.FromMilliseconds(100));
            return Array.TrueForAll(ended, result => result);
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (Exception)
        {
            // An exporter that throws has not exported.
            return false;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0 || !IsOn)
        {
            return;
        }

        _traces?.Dispose();
        _metrics?.Dispose();
        _logs?.Dispose();
    }

    // The host disposes its providers; the factory is this class's to dispose.
    private sealed class ForwardingLoggerProvider(ILoggerFactory factory) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => factory.CreateLogger(categoryName);

        public void Dispose()
        {
        }
    }
}
