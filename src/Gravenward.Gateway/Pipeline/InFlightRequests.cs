namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// The main-port requests that have not yet handed over their last audit entry, so that <c>gateway_stop</c> is written
/// only after them (OPS-3). At a stop, those still running when their time is up are aborted (<see cref="AbortAsync"/>):
/// <see cref="Aborting"/> cancels their work, and each records itself as <c>shutdown_aborted</c>;
/// <see cref="RecordRemainingAsShutdownAborted"/> records any that have not done so in the time they are then given.
/// </summary>
internal sealed class InFlightRequests : IDisposable
{
    private static readonly TimeSpan _poll = TimeSpan.FromMilliseconds(20);

    private readonly Lock _gate = new();
    private readonly HashSet<IInFlightRequest> _requests = [];
    private readonly CancellationTokenSource _aborting = new();

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _requests.Count;
            }
        }
    }

    /// <summary>Cancelled once a stop has given the requests in flight their time (OPS-3).</summary>
    public CancellationToken Aborting => _aborting.Token;

    public bool IsAborting => _aborting.IsCancellationRequested;

    public void Enter(IInFlightRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        lock (_gate)
        {
            _requests.Add(request);
        }
    }

    public void Exit(IInFlightRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        lock (_gate)
        {
            _requests.Remove(request);
        }
    }

    /// <summary>True once none is left; false when <paramref name="timeout"/> ran out first.</summary>
    public async Task<bool> WaitUntilIdleAsync(TimeSpan timeout, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        var started = timeProvider.GetTimestamp();
        while (Count > 0)
        {
            if (timeProvider.GetElapsedTime(started) >= timeout)
            {
                return false;
            }

            await Task.Delay(_poll, timeProvider);
        }

        return true;
    }

    public Task AbortAsync() => _aborting.CancelAsync();

    /// <summary>
    /// Records every request still in flight as <c>shutdown_aborted</c>, unless it has handed over its last entry
    /// meanwhile, so that no request has two, or is handing its allow to the writer, so that no completion is queued ahead
    /// of its decision entry. Returns how many were recorded here.
    /// </summary>
    public int RecordRemainingAsShutdownAborted()
    {
        IInFlightRequest[] remaining;
        lock (_gate)
        {
            remaining = [.. _requests];
        }

        var recorded = 0;
        foreach (var request in remaining)
        {
            if (request.TryRecordShutdownAborted())
            {
                recorded++;
            }
        }

        return recorded;
    }

    public void Dispose()
    {
        _aborting.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>One request in <see cref="InFlightRequests"/>.</summary>
internal interface IInFlightRequest
{
    /// <summary>
    /// Hands over the request's last entry with reason <c>shutdown_aborted</c>: its completion, or a deny when it has
    /// handed over no decision entry yet. False when it has handed over its last entry already, or is handing its allow to
    /// the writer: it then finishes that itself.
    /// </summary>
    bool TryRecordShutdownAborted();
}
