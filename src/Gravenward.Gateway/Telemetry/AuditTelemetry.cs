using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-2 metrics observed from the audit writer: the queue length, the dropped deny entries (section 7.7) and the free
/// disk space of the audit folder. The free space is read every <see cref="DiskInterval"/> on a timer of its own, off
/// the request path, once the writer's start has ended, and the last value is what the metric reports. While it cannot
/// be read the metric has no value, and the first failure of a streak is logged as a warning. The read is a system call
/// that can hang, on a network file system that stops answering for instance, so it runs on a thread of its own and is
/// given up after <see cref="DefaultDiskReadTimeout"/>: neither the loop nor the host's stop ever waits for it (DEP-2).
/// </summary>
internal sealed partial class AuditTelemetry : BackgroundService
{
    public const string QueueLengthName = "gravenward.audit.queue.length";
    public const string DiskAvailableName = "gravenward.audit.disk.available";
    public const string DeniesDroppedName = "gravenward.audit.denies_dropped";

    public static readonly TimeSpan DiskInterval = TimeSpan.FromSeconds(30);

    public static readonly TimeSpan DefaultDiskReadTimeout = TimeSpan.FromSeconds(5);

    // _diskAvailable when no value has been read, or the last read failed.
    private const long _unknown = -1;

    private readonly AuditWriter _writer;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Func<string, long> _readAvailable;
    private long _diskAvailable = _unknown;
    private bool _failureLogged;

    // A read that has not ended. The next refresh waits for it again rather than starting another, so a hung file
    // system holds one thread at most.
    private Task<long>? _pendingRead;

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

    /// <summary><see cref="DefaultDiskReadTimeout"/>; a test can make it shorter.</summary>
    internal TimeSpan DiskReadTimeout { get; init; } = DefaultDiskReadTimeout;

    /// <summary>The last value read, or null when none has been read or the last read failed.</summary>
    internal long? DiskAvailable => Interlocked.Read(ref _diskAvailable) is var bytes and >= 0 ? bytes : null;

    /// <summary>
    /// Reads the free space once and keeps it for the metric. A read that has not ended within
    /// <see cref="DiskReadTimeout"/> counts as failed; only <paramref name="cancellationToken"/> makes this throw.
    /// </summary>
    internal async Task RefreshDiskAvailableAsync(CancellationToken cancellationToken)
    {
        var folder = _writer.Folder;
        var read = _pendingRead is { IsCompleted: false } pending
            ? pending
            : Task.Run(() => _readAvailable(folder), CancellationToken.None);
        _pendingRead = read;

        try
        {
            var bytes = await read.WaitAsync(DiskReadTimeout, _time, cancellationToken);
            Interlocked.Exchange(ref _diskAvailable, Math.Max(bytes, 0));
            _failureLogged = false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Interlocked.Exchange(ref _diskAvailable, _unknown);
            if (!_failureLogged)
            {
                _failureLogged = true;
                WarnDiskUnreadable(_logger, folder, ex);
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
                await RefreshDiskAvailableAsync(stoppingToken);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The host is stopping; a read still under way is left to end on its own.
        }
    }

    // DriveInfo takes any path on Unix and asks statfs about it, so this is the file system the folder is on, mount
    // point or not; on Windows it is the folder's drive.
    private static long AvailableFreeSpace(string folder) => new DriveInfo(folder).AvailableFreeSpace;

    private IEnumerable<Measurement<long>> ObserveDiskAvailable() =>
        DiskAvailable is { } bytes ? [new Measurement<long>(bytes)] : [];

    // CA1873: the exception's type name is taken only when the warning is written.
    private static void WarnDiskUnreadable(ILogger logger, string folder, Exception exception)
    {
        if (logger.IsEnabled(LogLevel.Warning))
        {
            LogDiskUnreadable(logger, folder, exception.GetType().Name);
        }
    }

    [LoggerMessage(EventId = 1, EventName = "audit_disk_space_unreadable", Level = LogLevel.Warning,
        Message = "the free disk space of the audit folder {Folder} cannot be read ({Problem}); the metric has no "
            + "value until it can (TEL-2)")]
    private static partial void LogDiskUnreadable(ILogger logger, string folder, string problem);
}
