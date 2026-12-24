using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-2 metrics observed from the audit writer: the queue length, the dropped deny entries (section 7.7) and the free
/// disk space of the audit folder. The free space is read every <see cref="DiskInterval"/> on a timer of its own, off
/// the request path, once the writer's start has ended, and the last value is what the metric reports. While it cannot
/// be read the metric has no value, and the first failure of a streak is logged as a warning.
/// </summary>
internal sealed partial class AuditTelemetry : BackgroundService
{
    public const string QueueLengthName = "gravenward.audit.queue.length";
    public const string DiskAvailableName = "gravenward.audit.disk.available";
    public const string DeniesDroppedName = "gravenward.audit.denies_dropped";

    public static readonly TimeSpan DiskInterval = TimeSpan.FromSeconds(30);

    // _diskAvailable when no value has been read, or the last read failed.
    private const long _unknown = -1;

    private readonly AuditWriter _writer;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Func<string, long> _readAvailable;
    private long _diskAvailable = _unknown;
    private bool _failureLogged;

    public AuditTelemetry(GatewayMetrics metrics, AuditWriter writer, TimeProvider time, ILogger<AuditTelemetry> logger)
        : this(metrics, writer, time, logger, AvailableFreeSpace)
    {
    }

    /// <param name="readAvailable">
    /// Reads the bytes free for the gateway's user in a folder; a test can replace it.
    /// </param>
    internal AuditTelemetry(
        GatewayMetrics metrics,
        AuditWriter writer,
        TimeProvider time,
        ILogger logger,
        Func<string, long> readAvailable)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(readAvailable);
        _writer = writer;
        _time = time;
        _logger = logger;
        _readAvailable = readAvailable;

        var meter = metrics.Meter;
        meter.CreateObservableGauge<int>(
            QueueLengthName,
            () => _writer.QueueLength,
            unit: "{entry}",
            description: "Audit entries queued and not yet written (section 7.5).");
        meter.CreateObservableGauge<long>(
            DiskAvailableName,
            ObserveDiskAvailable,
            unit: "By",
            description: "Bytes free for the gateway in the file system of the audit folder.");
        meter.CreateObservableCounter<long>(
            DeniesDroppedName,
            () => _writer.DeniesDropped,
            unit: "{entry}",
            description: "Deny decision entries dropped while the audit queue was at least 90% full (section 7.7).");
    }

    /// <summary>The last value read, or null when none has been read or the last read failed.</summary>
    internal long? DiskAvailable => Interlocked.Read(ref _diskAvailable) is var bytes and >= 0 ? bytes : null;

    /// <summary>Reads the free space once and keeps it for the metric.</summary>
    internal void RefreshDiskAvailable()
    {
        try
        {
            Interlocked.Exchange(ref _diskAvailable, Math.Max(_readAvailable(_writer.Folder), 0));
            _failureLogged = false;
        }
        catch (Exception ex)
        {
            Interlocked.Exchange(ref _diskAvailable, _unknown);
            if (!_failureLogged)
            {
                _failureLogged = true;
                LogDiskUnreadable(_logger, _writer.Folder, ex.GetType().Name);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // The writer creates the folder at its start, so a read before then would only fail.
            await _writer.Started.WaitAsync(stoppingToken);
            using var timer = new PeriodicTimer(DiskInterval, _time);
            do
            {
                RefreshDiskAvailable();
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The host is stopping.
        }
    }

    // DriveInfo takes any path on Unix and asks statfs about it, so this is the file system the folder is on, mount
    // point or not; on Windows it is the folder's drive.
    private static long AvailableFreeSpace(string folder) => new DriveInfo(folder).AvailableFreeSpace;

    private IEnumerable<Measurement<long>> ObserveDiskAvailable() =>
        DiskAvailable is { } bytes ? [new Measurement<long>(bytes)] : [];

    [LoggerMessage(EventId = 1, EventName = "audit_disk_space_unreadable", Level = LogLevel.Warning,
        Message = "the free disk space of the audit folder {Folder} cannot be read ({Problem}); the metric has no "
            + "value until it can (TEL-2)")]
    private static partial void LogDiskUnreadable(ILogger logger, string folder, string problem);
}
