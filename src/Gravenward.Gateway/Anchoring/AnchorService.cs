using Gravenward.Audit.Writing;
using Gravenward.Gateway.Auditing;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// ANC-1 to ANC-6: anchors the newest entry forced to disk (<see cref="AuditWriter.LastSynced"/>) at startup, once
/// <c>gateway_start</c> is synced; at least every <see cref="Interval"/>; and once <see cref="EntriesPerAnchor"/>
/// entries have been synced since the last anchor. Each new anchor is emitted, then recorded in an
/// <c>anchor_emitted</c> entry, which is tried again on later ticks until it is written; the next new anchor waits for
/// it. One dropped because the export queue is full was not emitted, so it is not recorded, and the next interval tries
/// the newest entry again.
/// When nothing but the last anchor's own entry has been written since, an interval emits the last anchor again,
/// without a new entry (ANC-5). The final anchor, at a stop, is <see cref="FinishAsync"/>, which the audit stop calls
/// once <c>gateway_stop</c> is on disk (OPS-3). Without an export (<c>OTEL_EXPORTER_OTLP_ENDPOINT</c> not set, or
/// <c>OTEL_SDK_DISABLED=true</c>) it only logs that anchoring is off.
/// </summary>
internal sealed partial class AnchorService : BackgroundService
{
    /// <summary>ANC-1, Should: an anchor once this many entries have been synced since the last one.</summary>
    public const long EntriesPerAnchor = 10_000;

    /// <summary>Why there is no export, when none is given: the endpoint is not set.</summary>
    public const string DefaultOffCause = $"{GatewaySettings.OtlpEndpointVariable} is not set";

    /// <summary>
    /// How often the service looks at the writer: as often as the writer syncs (AUD-10), so the 10,000-entry anchor is
    /// at most about a second late. A tick waits at most this long for an <c>anchor_emitted</c> write.
    /// </summary>
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);

    private readonly AuditWriter _writer;
    private readonly AnchorExport? _export;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly string _offCause;
    private readonly Lock _gate = new();

    // Under _gate: the last new anchor emitted; when an anchor was last emitted or dropped (null before the first
    // try); the seq of the last anchor's anchor_emitted entry (null until written) and whether that entry is still
    // owed; the write of it under way (completed when none); and the seq of the last new anchor dropped.
    private AuditSyncPoint? _last;
    private long? _lastTriedAt;
    private long? _lastEntrySeq;
    private bool _recordOwed;
    private Task _recording = Task.CompletedTask;
    private long _lastDroppedSeq;
    private bool _finished;
    private bool _appendFailureLogged;
    private bool _dropLogged;

    // The tick loop's own.
    private bool _tickFailureLogged;
    private int _disposed;

    /// <param name="export">Null when anchoring is off.</param>
    /// <param name="offCause">
    /// Why anchoring is off, for its warning (<see cref="GatewaySettings.ExportOffCause"/>); never the endpoint.
    /// </param>
    public AnchorService(
        AuditWriter writer,
        AnchorExport? export,
        TimeSpan interval,
        TimeProvider time,
        ILogger logger,
        string offCause = DefaultOffCause)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentException.ThrowIfNullOrEmpty(offCause);
        _writer = writer;
        _export = export;
        Interval = interval;
        _time = time;
        _logger = logger;
        _offCause = offCause;
    }

    /// <summary>ANC-1: <c>GRAVENWARD_ANCHOR_INTERVAL_S</c>.</summary>
    public TimeSpan Interval { get; }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        if (_export is null)
        {
            LogAnchoringOff(_logger, _offCause);
        }

        return base.StartAsync(cancellationToken);
    }

    /// <summary>
    /// OPS-3: emits the final anchor, the newest synced entry, which after a clean stop is <c>gateway_stop</c>, and
    /// writes nothing after it; then gives the export at most <see cref="AnchorExport.FlushTimeout"/>. Later ticks do
    /// nothing. Called by the audit stop after the writer is disposed.
    /// </summary>
    public async Task FinishAsync()
    {
        if (_export is not { } export)
        {
            return;
        }

        lock (_gate)
        {
            if (_finished)
            {
                return;
            }

            _finished = true;
            if (_writer.LastSynced is { } synced)
            {
                NoteDrop(export.Emit(synced));
            }
        }

        // Shutdown blocks its thread until the export ends or the time is up, so it runs off the caller's.
        if (!await Task.Run(() => export.Shutdown(AnchorExport.FlushTimeout)))
        {
            LogFinalExportUnfinished(_logger, AnchorExport.FlushTimeout.TotalSeconds);
        }
    }

    // The container disposes it twice: as itself and as a hosted service.
    public override void Dispose()
    {
        GC.SuppressFinalize(this);
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _export?.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_export is null)
        {
            return;
        }

        try
        {
            await _writer.Started.WaitAsync(stoppingToken);
            using var timer = new PeriodicTimer(PollInterval, _time);
            do
            {
                try
                {
                    await TickAsync(stoppingToken);
                    _tickFailureLogged = false;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // An anchor that fails must not stop the gateway; the next tick tries again. Logged once a streak.
                    if (!_tickFailureLogged)
                    {
                        _tickFailureLogged = true;
                        if (_logger.IsEnabled(LogLevel.Warning))
                        {
                            LogTickFailed(_logger, ex.GetType().Name);
                        }
                    }
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The host is stopping; the final anchor is FinishAsync.
        }
    }

    /// <summary>
    /// One look at the writer: the startup anchor, an anchor after 10,000 entries, or the interval's anchor; and the
    /// <c>anchor_emitted</c> entry still owed, if any.
    /// </summary>
    internal async Task TickAsync(CancellationToken cancellationToken)
    {
        if (_export is not { } export)
        {
            return;
        }

        cancellationToken.ThrowIfCancellationRequested();
        Task recording;
        lock (_gate)
        {
            if (_finished)
            {
                return;
            }

            Emit(export);
            recording = RecordIfOwed();
        }

        // A write that hangs holds up neither the next tick nor the final anchor: it goes on, and the entry stays owed.
        try
        {
            await recording.WaitAsync(PollInterval, _time, cancellationToken);
        }
        catch (TimeoutException)
        {
            // The next tick looks again.
        }
    }

    // Under _gate.
    private void Emit(AnchorExport export)
    {
        // Read before readiness, which can then already be the readiness of a new chain that the writer started
        // between the two reads. That is benign: synced still names an entry that was forced to disk, so an anchor of
        // it is true, and its anchor_emitted is written only while LastSynced is still in the anchor's chain
        // (RecordIfOwed); the next tick finds the new chain and starts over from it.
        var synced = _writer.LastSynced;

        // Section 7.5: the writer started a new chain, as the log files of the last anchor's chain were gone; it may
        // keep that chain's instance_id (an unfinished first start), so the writer's generation tells them apart. The
        // new chain is anchored as at a start, at once once its gateway_start is on disk, and its seq are not compared
        // with the other chain's; an anchor_emitted still owed to the chain that is gone goes with it.
        if (_last is { } anchored && synced is not null && !anchored.IsSameChainAs(synced))
        {
            _last = null;
            _lastTriedAt = null;
            _lastEntrySeq = null;
            _recordOwed = false;
            _lastDroppedSeq = 0;
        }

        // A new anchor waits for a writer that can record it, and for the last one's entry; meanwhile the interval
        // emits the last anchor again.
        var canRecord = _writer.State.IsReady && !_recordOwed;
        if (_last is null)
        {
            if (canRecord
                && synced is not null
                && _writer.GatewayStartSeq is { } start
                && synced.Seq >= start
                && !IntervalPending())
            {
                EmitNew(export, synced);
            }

            return;
        }

        var isNew = synced is not null && IsNewSince(_last, synced);
        if (canRecord && isNew && synced!.Seq >= Math.Max(_last.Seq, _lastDroppedSeq) + EntriesPerAnchor)
        {
            EmitNew(export, synced);
            return;
        }

        if (IntervalPending())
        {
            return;
        }

        if (canRecord && isNew)
        {
            EmitNew(export, synced!);
            return;
        }

        // ANC-5: the same anchor again, without an anchor_emitted entry, which would itself be a new entry.
        NoteDrop(export.Emit(_last));
        _lastTriedAt = _time.GetTimestamp();
    }

    // Until the last tick before the interval is over, so that anchors are never more than the interval apart.
    private bool IntervalPending() =>
        _lastTriedAt is { } triedAt && _time.GetElapsedTime(triedAt) <= Interval - PollInterval;

    // Whether an entry other than the last anchor's own anchor_emitted has been synced since that anchor.
    private bool IsNewSince(AuditSyncPoint last, AuditSyncPoint synced) =>
        synced.Seq > last.Seq && !(synced.Seq == last.Seq + 1 && synced.Seq == _lastEntrySeq);

    // A drop still counts as a try for the schedule, so that a full queue costs one drop per interval or 10,000
    // entries, not one per tick.
    private void EmitNew(AnchorExport export, AuditSyncPoint anchor)
    {
        _lastTriedAt = _time.GetTimestamp();
        var emitted = export.Emit(anchor);
        NoteDrop(emitted);
        if (!emitted)
        {
            _lastDroppedSeq = anchor.Seq;
            return;
        }

        _last = anchor;
        _lastEntrySeq = null;
        _recordOwed = true;
    }

    // Under _gate. Logs the first drop after an anchor was handed over; the metric counts each one.
    private void NoteDrop(bool emitted)
    {
        if (emitted)
        {
            _dropLogged = false;
        }
        else if (!_dropLogged)
        {
            _dropLogged = true;
            LogAnchorDropped(_logger);
        }
    }

    // Under _gate. Starts the owed write unless one is under way; one at a time, and only while the writer can take it,
    // which it never can after gateway_stop (section 7.7), and while it still writes the anchor's chain: once it has
    // started a new one, Emit drops the owed entry at the next tick, as it would name an entry of another chain.
    // Readiness is read before the synced point, which the writer moves to a new chain before it is ready there.
    private Task RecordIfOwed()
    {
        if (_recordOwed
            && _recording.IsCompleted
            && _writer.State.IsReady
            && (_writer.LastSynced is not { } synced || _last!.IsSameChainAs(synced)))
        {
            _recording = RecordAsync(_last!);
        }

        return _recording;
    }

    // Written after the anchor was emitted (ANC-4): the entry says it was handed over, not that it arrived. Never
    // throws.
    private async Task RecordAsync(AuditSyncPoint anchor)
    {
        AuditAppendResult result;
        try
        {
            // Not the stop's token: an anchor emitted is still recorded when the stop begins. Once gateway_stop has
            // been asked for, the writer answers Stopped at once.
            result = await _writer.AppendAsync(AuditEntries.AnchorEmitted(anchor), CancellationToken.None);
        }
        catch (Exception)
        {
            result = AuditAppendResult.NotWritten(AuditAppendStatus.Failed);
        }

        lock (_gate)
        {
            if (result.IsWritten)
            {
                if (ReferenceEquals(_last, anchor))
                {
                    _lastEntrySeq = result.Seq;
                    _recordOwed = false;
                }

                _appendFailureLogged = false;
            }
            else if (!_appendFailureLogged && result.Status != AuditAppendStatus.Stopped)
            {
                _appendFailureLogged = true;
                LogRecordNotWritten(_logger, anchor.Seq, result.Status);
            }
        }
    }

    [LoggerMessage(EventId = 1, EventName = "anchoring_off", Level = LogLevel.Warning,
        Message = "anchoring is off: {Cause} (ANC-3)")]
    private static partial void LogAnchoringOff(ILogger logger, string cause);

    [LoggerMessage(EventId = 2, EventName = "anchor_final_export_unfinished", Level = LogLevel.Warning,
        Message = "the last anchors may not have been exported within {Seconds} s of the stop (ANC-5)")]
    private static partial void LogFinalExportUnfinished(ILogger logger, double seconds);

    [LoggerMessage(EventId = 3, EventName = "anchor_failed", Level = LogLevel.Warning,
        Message = "an anchor could not be made: {Problem}")]
    private static partial void LogTickFailed(ILogger logger, string problem);

    [LoggerMessage(EventId = 4, EventName = "anchor_dropped", Level = LogLevel.Warning,
        Message = "an anchor was dropped: the export queue is full or the export has stopped (ANC-5)")]
    private static partial void LogAnchorDropped(ILogger logger);

    [LoggerMessage(EventId = 5, EventName = "anchor_emitted_not_written", Level = LogLevel.Warning,
        Message = "anchor_emitted for seq {Seq} was not written ({Status}); the anchor was emitted, and the entry is "
            + "tried again (ANC-4)")]
    private static partial void LogRecordNotWritten(ILogger logger, long seq, AuditAppendStatus status);
}
