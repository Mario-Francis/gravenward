using Gravenward.Audit.Writing;
using Gravenward.Core;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Resources;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// ANC-2, ANC-3: anchors as OpenTelemetry log records, through a logger factory of their own that has the OpenTelemetry
/// provider only, apart from the host's logging. A record is handed to a batch processor and exported on its thread, so
/// <see cref="Emit"/> never waits for the collector. At most <see cref="QueueSize"/> records wait for their export;
/// with the queue full, <see cref="Emit"/> drops the record rather than blocking or growing, and counts it (ANC-5,
/// TEL-2).
/// </summary>
/// <remarks>
/// Each record has the event name <c>gravenward.audit.anchor</c> (the <see cref="EventId"/> name, which the OTLP
/// exporter writes to the LogRecord <c>event_name</c> field of OTLP 1.5 and later), severity Information, an empty
/// body, the attributes <c>instance_id</c>, <c>seq</c> (an integer), <c>hash</c>, <c>ts</c> and <c>gateway_version</c>,
/// and the resource <c>service.name</c> <c>gravenward</c> and <c>service.version</c>. The attribute names are the
/// anchor file's (section 7.8).
/// </remarks>
internal sealed class AnchorExport : IDisposable
{
    public const string CategoryName = "Gravenward.Audit.Anchor";
    public const string EventName = "gravenward.audit.anchor";
    public const string ServiceName = "gravenward";
    public const string InstanceIdAttribute = "instance_id";
    public const string SeqAttribute = "seq";
    public const string HashAttribute = "hash";
    public const string TsAttribute = "ts";
    public const string GatewayVersionAttribute = "gateway_version";

    /// <summary>
    /// The most records handed to the processor whose export has not ended, the one under way included. An anchor goes
    /// out about once a second at most, so the queue fills only when exports stop ending, which the exporter's own
    /// timeout prevents; it bounds the memory if they do.
    /// </summary>
    public const int QueueSize = 2048;

    /// <summary>The most records in one export, the SDK's default.</summary>
    public const int MaxExportBatchSize = 512;

    /// <summary>
    /// How long a record may wait for the next export, so that an anchor leaves soon after it is emitted.
    /// </summary>
    public static readonly TimeSpan ExportDelay = TimeSpan.FromSeconds(1);

    /// <summary>OPS-3: the most time the stop gives the last anchors to be exported.</summary>
    public static readonly TimeSpan FlushTimeout = TimeSpan.FromSeconds(5);

    public static readonly EventId EventId = new(1, EventName);

    private const string _logsPath = "v1/logs";

    private readonly ILoggerFactory _factory;
    private readonly ILogger _logger;
    private readonly BatchLogRecordExportProcessor _processor;
    private readonly CountingLogExporter _counting;

    /// <param name="exporter">The exporter that sends the records; it is disposed with this.</param>
    /// <param name="queueSize"><see cref="QueueSize"/>; a test can make it smaller.</param>
    internal AnchorExport(BaseExporter<LogRecord> exporter, AnchorMetrics metrics, int queueSize = QueueSize)
    {
        ArgumentNullException.ThrowIfNull(exporter);
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(queueSize);
        var batchSize = Math.Min(MaxExportBatchSize, queueSize);
        _counting = new CountingLogExporter(exporter, metrics, queueSize);

        // The SDK drops a record that finds its queue full without saying so, so the counting exporter keeps the bound,
        // and the SDK's queue has room for one batch more: the processor frees a batch's places as it reads the batch,
        // which can be just after the export ended and the counting exporter gave them back.
        var processor = new BatchLogRecordExportProcessor(
            _counting,
            maxQueueSize: queueSize + batchSize,
            scheduledDelayMilliseconds: (int)ExportDelay.TotalMilliseconds,
            maxExportBatchSize: batchSize);
        var holder = new ExporterParent(exporter);
        _processor = processor;
        _factory = LoggerFactory.Create(logging =>
        {
            logging.SetMinimumLevel(LogLevel.Information);
            logging.AddOpenTelemetry(options =>
            {
                options.SetResourceBuilder(
                    ResourceBuilder.CreateDefault().AddService(ServiceName, serviceVersion: BuildInfo.Version));
                options.AddProcessor(processor);
                options.AddProcessor(holder);
            });
        });
        _logger = _factory.CreateLogger(CategoryName);
    }

    /// <summary>
    /// The OTLP exporter for <paramref name="endpoint"/>, <c>OTEL_EXPORTER_OTLP_ENDPOINT</c>. The exporter's other
    /// standard variables (headers, timeout, compression) are read by the SDK from the environment as usual.
    /// </summary>
    public static AnchorExport CreateOtlp(Uri endpoint, OtlpExportProtocol? protocol, AnchorMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var options = new OtlpExporterOptions();
        if (protocol is { } chosen)
        {
            options.Protocol = chosen;
        }

        options.Endpoint = LogsEndpoint(endpoint, options.Protocol);
        return new AnchorExport(new OtlpLogExporter(options), metrics);
    }

    /// <summary>
    /// The OpenTelemetry specification makes <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> a base URL, to which OTLP/HTTP adds the
    /// signal's path. The SDK adds it only to an endpoint it read itself, not to one set in its options, so it is added
    /// here; gRPC takes the base URL as it is.
    /// </summary>
    internal static Uri LogsEndpoint(Uri endpoint, OtlpExportProtocol protocol)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (protocol != OtlpExportProtocol.HttpProtobuf)
        {
            return endpoint;
        }

        var builder = new UriBuilder(endpoint);
        var path = builder.Path.TrimEnd('/');
        builder.Path = path.EndsWith("/" + _logsPath, StringComparison.Ordinal) ? path : path + "/" + _logsPath;
        return builder.Uri;
    }

    /// <summary>Records handed to the processor whose export has not ended.</summary>
    internal long Pending => _counting.Pending;

    /// <summary>
    /// Hands the record to the processor and returns; the export happens later, on the processor's thread. False when
    /// the record was dropped, and counted, because the queue is full or the export has been shut down.
    /// </summary>
    public bool Emit(AuditSyncPoint anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        if (!_counting.TryReserve())
        {
            return false;
        }

        // A logger that takes no records any more drops this one, counted like any other.
        if (!_logger.IsEnabled(LogLevel.Information))
        {
            _counting.Unreserve();
            return false;
        }

        KeyValuePair<string, object?>[] attributes =
        [
            new(InstanceIdAttribute, anchor.InstanceId),
            new(SeqAttribute, anchor.Seq),
            new(HashAttribute, anchor.Hash),
            new(TsAttribute, anchor.Timestamp),
            new(GatewayVersionAttribute, BuildInfo.Version),
        ];

        try
        {
            // No message template, so no {OriginalFormat} attribute; the formatter's empty text is the body.
            _logger.Log(LogLevel.Information, EventId, attributes, exception: null, static (_, _) => string.Empty);
        }
        catch (Exception)
        {
            _counting.Unreserve();
            throw;
        }

        return true;
    }

    /// <summary>
    /// Exports what is queued and stops the processor, waiting at most <paramref name="timeout"/>. False when the
    /// export did not finish in time or failed; the records whose export had not ended are then counted as dropped.
    /// Later records are dropped too.
    /// </summary>
    public bool Shutdown(TimeSpan timeout)
    {
        var shutDown = _processor.Shutdown((int)timeout.TotalMilliseconds);

        // The processor's answer does not say whether its export ended in time; what is still pending does.
        return _counting.Close() == 0 && shutDown;
    }

    /// <summary>Exports what is queued now, for tests, rather than at the processor's next scheduled export.</summary>
    internal bool ForceFlush(TimeSpan timeout) => _processor.ForceFlush((int)timeout.TotalMilliseconds);

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        _factory.Dispose();
    }
}
