using System.Globalization;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Auditing;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// ANC-1 to ANC-6: anchors the newest entry forced to disk (<see cref="AuditWriter.LastSynced"/>) at startup, once
/// <c>gateway_start</c> is synced; at least every <see cref="Interval"/>; and once <see cref="EntriesPerAnchor"/> entries
/// have been synced since the last anchor. Each new anchor is emitted, then recorded in an <c>anchor_emitted</c> entry;
/// one dropped because the export queue is full was not emitted, so it is not recorded, and the next anchor due tries
/// the newest entry again. When nothing but that entry has been written since the last anchor, an interval emits the last anchor again, without
/// a new entry (ANC-5). The final anchor, at a stop, is <see cref="FinishAsync"/>, which the audit stop calls once
/// <c>gateway_stop</c> is on disk (OPS-3). Without an export (<c>OTEL_EXPORTER_OTLP_ENDPOINT</c> not set) it only logs
/// that anchoring is off.
/// </summary>
internal sealed class AnchorService : BackgroundService
{
    /// <summary>ANC-1, Should: an anchor once this many entries have been synced since the last one.</summary>
    public const long EntriesPerAnchor = 10_000;

    public const string AnchoringOffWarning = "anchoring is off: OTEL_EXPORTER_OTLP_ENDPOINT is not set (ANC-3)";

    /// <summary>
    /// How often the service looks at the writer: as often as the writer syncs (AUD-10), so the 10,000-entry anchor is
    /// at most about a second late.
    /// </summary>
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);

    private const string _logPrefix = "gravenward: anchor: ";
    private const string _offPrefix = "gravenward: warning: ";

    private readonly AuditWriter _writer;
    private readonly AnchorExport? _export;
    private readonly TimeProvider _time;
    private readonly TextWriter _log;
    private readonly SemaphoreSlim _gate = new(1, 1);

    // Under _gate: the last anchor emitted, when (or when the last one was dropped), the seq of its anchor_emitted entry
    // (null until written), and the seq of the last new anchor dropped.
    private AuditSyncPoint? _last;
    private long _lastEmittedAt;
    private long? _lastEntrySeq;
    private long _lastDroppedSeq;
    private bool _finished;
    private bool _appendFailureLogged;
    private bool _dropLogged;
    private int _disposed;

    /// <param name="export">Null when anchoring is off.</param>
    public AnchorService(AuditWriter writer, AnchorExport? export, TimeSpan interval, TimeProvider time, TextWriter log)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(log);
        _writer = writer;
        _export = export;
        Interval = interval;
        _time = time;
        _log = log;
    }

    /// <summary>ANC-1: <c>GRAVENWARD_ANCHOR_INTERVAL_S</c>.</summary>
    public TimeSpan Interval { get; }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        if (_export is null)
        {
            Log(AnchoringOffWarning, prefix: _offPrefix);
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

        await _gate.WaitAsync();
        try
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
        finally
        {
            _gate.Release();
        }

        // Shutdown blocks its thread until the export ends or the time is up, so it runs off the caller's.
        if (!await Task.Run(() => export.Shutdown(AnchorExport.FlushTimeout)))
        {
            Log(string.Create(
                CultureInfo.InvariantCulture,
                $"the last anchors may not have been exported within {AnchorExport.FlushTimeout.TotalSeconds} s of the stop (ANC-5)"));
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
        _gate.Dispose();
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
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // An anchor that fails must not stop the gateway; the next tick tries again.
                    Log($"an anchor could not be made: {ex.GetType().Name}");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The host is stopping; the final anchor is FinishAsync.
        }
    }

    /// <summary>One look at the writer: the startup anchor, an anchor after 10,000 entries, or the interval's anchor.</summary>
    internal async Task TickAsync(CancellationToken cancellationToken)
    {
        if (_export is not { } export)
        {
            return;
        }

        AuditSyncPoint? emitted;
        await _gate.WaitAsync(cancellationToken);
        try
        {
            emitted = _finished ? null : Emit(export);
        }
        finally
        {
            _gate.Release();
        }

        // Outside the lock, so that a write that hangs never holds up the final anchor.
        if (emitted is not null)
        {
            await RecordAsync(emitted, cancellationToken);
        }
    }

    // Under _gate. Returns a new anchor, which then needs its anchor_emitted entry (ANC-4), or null.
    private AuditSyncPoint? Emit(AnchorExport export)
    {
        var synced = _writer.LastSynced;

        // A new anchor waits for a writer that can record it; meanwhile the interval emits the last anchor again.
        var canWrite = _writer.State.Status == AuditWriterStatus.Ready;
        if (_last is null)
        {
            return canWrite && synced is not null && _writer.GatewayStartSeq is { } start && synced.Seq >= start
                ? EmitNew(export, synced)
                : null;
        }

        var isNew = synced is not null && IsNewSince(_last, synced);
        if (canWrite && isNew && synced!.Seq >= Math.Max(_last.Seq, _lastDroppedSeq) + EntriesPerAnchor)
        {
            return EmitNew(export, synced);
        }

        // The last tick before the interval would be over, so that anchors are never more than the interval apart.
        if (_time.GetElapsedTime(_lastEmittedAt) <= Interval - PollInterval)
        {
            return null;
        }

        if (canWrite && isNew)
        {
            return EmitNew(export, synced!);
        }

        // ANC-5: the same anchor again, without an anchor_emitted entry, which would itself be a new entry.
        NoteDrop(export.Emit(_last));
        _lastEmittedAt = _time.GetTimestamp();
        return null;
    }

    // Whether an entry other than the last anchor's own anchor_emitted has been synced since that anchor.
    private bool IsNewSince(AuditSyncPoint last, AuditSyncPoint synced) =>
        synced.Seq > last.Seq && !(synced.Seq == last.Seq + 1 && synced.Seq == _lastEntrySeq);

    // Null when the anchor was dropped. A drop still counts as an anchor for the schedule, so that a full queue costs
    // one drop per interval or 10,000 entries, not one per tick.
    private AuditSyncPoint? EmitNew(AnchorExport export, AuditSyncPoint anchor)
    {
        _lastEmittedAt = _time.GetTimestamp();
        var emitted = export.Emit(anchor);
        NoteDrop(emitted);
        if (!emitted)
        {
            _lastDroppedSeq = anchor.Seq;
            return null;
        }

        _last = anchor;
        _lastEntrySeq = null;
        return anchor;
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
            Log("an anchor was dropped: the export queue is full (ANC-5)");
        }
    }

    // Written after the anchor was emitted (ANC-4): the entry says it was handed over, not that it arrived.
    private async Task RecordAsync(AuditSyncPoint anchor, CancellationToken cancellationToken)
    {
        var result = await _writer.AppendAsync(AuditEntries.AnchorEmitted(anchor), cancellationToken);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (result.IsWritten)
            {
                if (ReferenceEquals(_last, anchor))
                {
                    _lastEntrySeq = result.Seq;
                }

                _appendFailureLogged = false;
            }
            else if (!_appendFailureLogged && result.Status != AuditAppendStatus.Stopped)
            {
                _appendFailureLogged = true;
                Log(string.Create(
                    CultureInfo.InvariantCulture,
                    $"anchor_emitted for seq {anchor.Seq} was not written ({result.Status}); the anchor was emitted (ANC-4)"));
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private void Log(string message, string prefix = _logPrefix)
    {
        try
        {
            _log.WriteLine(prefix + message);
        }
        catch (Exception)
        {
            // Logging never stops anchoring.
        }
    }
}
