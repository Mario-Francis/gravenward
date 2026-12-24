using OpenTelemetry;
using OpenTelemetry.Logs;

namespace Gravenward.Gateway.Anchoring;

/// <summary>
/// ANC-5, TEL-2: hands each batch of anchor records to the real exporter, and bounds and counts the records waiting for
/// an export. <see cref="TryReserve"/> takes a place for a record before it is handed to the batch processor; a record
/// that finds none is dropped and counted. A batch gives its places back once its export has ended, whether it
/// succeeded, failed or threw, and a failed one is counted. <see cref="Close"/>, at the stop, counts as dropped the
/// records whose export has not ended. It runs on the batch processor's own thread, never on a request's. It does not
/// dispose the exporter: <see cref="ExporterParent"/> owns it.
/// </summary>
internal sealed class CountingLogExporter : BaseExporter<LogRecord>
{
    // _pending once closed: its records have been counted, so exports that end later count nothing.
    private const long _closed = -1;

    private readonly BaseExporter<LogRecord> _inner;
    private readonly AnchorMetrics _metrics;
    private readonly long _capacity;
    private long _pending;

    public CountingLogExporter(BaseExporter<LogRecord> inner, AnchorMetrics metrics, int capacity)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        _inner = inner;
        _metrics = metrics;
        _capacity = capacity;
    }

    /// <summary>Records handed to the processor whose export has not ended; 0 once closed.</summary>
    public long Pending => Math.Max(Interlocked.Read(ref _pending), 0);

    /// <summary>
    /// A place for one record, or false, with the record counted as dropped, when all are taken or closed.
    /// </summary>
    public bool TryReserve()
    {
        while (true)
        {
            var pending = Interlocked.Read(ref _pending);
            if (pending == _closed || pending >= _capacity)
            {
                _metrics.RecordDropped(1);
                return false;
            }

            if (Interlocked.CompareExchange(ref _pending, pending + 1, pending) == pending)
            {
                return true;
            }
        }
    }

    /// <summary>
    /// Gives back a place whose record was not handed over after all, and counts the record as dropped.
    /// </summary>
    public void Unreserve()
    {
        if (TryRelease(1))
        {
            _metrics.RecordDropped(1);
        }
    }

    /// <summary>
    /// Counts the records whose export has not ended as dropped, and returns how many; places are not given back after.
    /// </summary>
    public long Close()
    {
        var left = Interlocked.Exchange(ref _pending, _closed);
        if (left <= 0)
        {
            return 0;
        }

        _metrics.RecordDropped(left);
        return left;
    }

    public override ExportResult Export(in Batch<LogRecord> batch)
    {
        var count = batch.Count;
        ExportResult result;
        try
        {
            result = _inner.Export(batch);
        }
        catch (Exception)
        {
            // An exporter should answer Failure rather than throw; one that throws has failed all the same.
            result = ExportResult.Failure;
        }

        if (TryRelease(count) && result != ExportResult.Success && count > 0)
        {
            _metrics.RecordExportFailure(count);
        }

        return result;
    }

    protected override bool OnForceFlush(int timeoutMilliseconds) => _inner.ForceFlush(timeoutMilliseconds);

    protected override bool OnShutdown(int timeoutMilliseconds) => _inner.Shutdown(timeoutMilliseconds);

    // False once closed, when the records were counted already.
    private bool TryRelease(long count)
    {
        while (true)
        {
            var pending = Interlocked.Read(ref _pending);
            if (pending == _closed)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _pending, Math.Max(pending - count, 0), pending) == pending)
            {
                return true;
            }
        }
    }
}
