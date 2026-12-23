using System.Globalization;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Auditing;

/// <summary>
/// Starts the audit writer in the background when the host starts, so the health port answers while it waits for the
/// lock (AUD-13), and stops it when the host stops (OPS-3, section 7.7). The stop begins in <see cref="StoppingAsync"/>,
/// which the host calls before it stops any service: requests in flight get <see cref="DrainTimeout"/> to finish, while
/// the web server, which stops before this service, takes no new ones. Those still running are then aborted, and each
/// records itself as <c>shutdown_aborted</c>; one that has not handed over its entry <see cref="AbortGrace"/> later has
/// it handed over for it. Then <c>gateway_stop</c> is written as the writer's last entry, and the writer forces
/// everything to disk, closes the log file and releases the lock. Last, the final anchor names the newest synced entry,
/// <c>gateway_stop</c> after a clean stop, and the anchors still queued get a few seconds to be exported (T15).
/// </summary>
internal sealed class AuditStartup : IHostedLifecycleService
{
    /// <summary>OPS-3: how long requests in flight at a stop may take to finish.</summary>
    public static readonly TimeSpan DefaultDrainTimeout = TimeSpan.FromSeconds(30);

    /// <summary>How long aborted requests get to hand over their last entry before the stop hands it over for them.</summary>
    public static readonly TimeSpan DefaultAbortGrace = TimeSpan.FromSeconds(3);

    // Each step has its own limit, so a stop never waits for ever. At worst: 30 s for requests, 3 s after the abort and
    // 3 s more for any the server let in meanwhile, 5 s for gateway_stop, the writer's own 10 s for a write that hangs,
    // and 5 s for the last anchors' export (AnchorExport.FlushTimeout): 56 s, inside DEP-2's 60 s grace. The anchor
    // service, which stops before this one, only cancels its waits.
    internal static readonly TimeSpan StopEntryTimeout = TimeSpan.FromSeconds(5);

    private const string _logPrefix = "gravenward: audit: ";

    private readonly AuditWriter _writer;
    private readonly InFlightRequests _inFlight;
    private readonly TextWriter _log;
    private readonly AnchorService? _anchors;
    private Task? _drain;

    /// <param name="anchors">
    /// Emits the final anchor once the writer has stopped; null in tests of the stop alone.
    /// </param>
    public AuditStartup(AuditWriter writer, InFlightRequests inFlight, TextWriter log, AnchorService? anchors = null)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(inFlight);
        ArgumentNullException.ThrowIfNull(log);
        _writer = writer;
        _inFlight = inFlight;
        _log = log;
        _anchors = anchors;
    }

    /// <summary><see cref="DefaultDrainTimeout"/>; a test can make it shorter.</summary>
    internal TimeSpan DrainTimeout { get; init; } = DefaultDrainTimeout;

    /// <summary><see cref="DefaultAbortGrace"/>; a test can make it shorter.</summary>
    internal TimeSpan AbortGrace { get; init; } = DefaultAbortGrace;

    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _writer.Start();
        return Task.CompletedTask;
    }

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    // Before the web server stops, so that the requests' time counts from the start of the stop.
    public Task StoppingAsync(CancellationToken cancellationToken)
    {
        _drain ??= DrainAsync();
        return Task.CompletedTask;
    }

    // The host's token is not used: each step is bounded here, and gateway_stop and the final sync are what OPS-3 asks
    // for even once the host's time is up.
    // Whatever fails before, gateway_stop is still tried, the writer still disposed and the final anchor still emitted.
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await (_drain ??= DrainAsync());

            // A request the server let in after the drain, or one that ended only when the server closed its connection,
            // still hands over its entry before gateway_stop, or has it handed over for it.
            if (!await _inFlight.WaitUntilIdleAsync(AbortGrace, TimeProvider.System))
            {
                await AbortRemainingAsync();
            }
        }
        finally
        {
            try
            {
                await WriteGatewayStopAsync();
            }
            finally
            {
                try
                {
                    await _writer.DisposeAsync();
                }
                finally
                {
                    // After the dispose, which forces gateway_stop to disk, so the final anchor can name it (ANC-6).
                    if (_anchors is not null)
                    {
                        await _anchors.FinishAsync();
                    }
                }
            }
        }
    }

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task DrainAsync()
    {
        if (await _inFlight.WaitUntilIdleAsync(DrainTimeout, TimeProvider.System))
        {
            return;
        }

        Log(string.Create(
            CultureInfo.InvariantCulture,
            $"{_inFlight.Count} requests had not ended {DrainTimeout.TotalSeconds} s after the stop began; they are aborted and recorded as shutdown_aborted (OPS-3)"));
        await _inFlight.AbortAsync();
        if (!await _inFlight.WaitUntilIdleAsync(AbortGrace, TimeProvider.System))
        {
            await AbortRemainingAsync();
        }
    }

    private async Task AbortRemainingAsync()
    {
        if (!_inFlight.IsAborting)
        {
            await _inFlight.AbortAsync();
        }

        var recorded = _inFlight.RecordRemainingAsShutdownAborted();
        if (recorded > 0)
        {
            Log(string.Create(
                CultureInfo.InvariantCulture,
                $"{recorded} aborted requests had not ended {AbortGrace.TotalSeconds} s later; their shutdown_aborted entries are handed over for them"));
        }
    }

    private async Task WriteGatewayStopAsync()
    {
        using var timeout = new CancellationTokenSource(StopEntryTimeout);
        try
        {
            var result = await _writer.AppendLastAsync(AuditEntries.GatewayStop(), timeout.Token);

            // NotReady: the writer never became ready in this run, so there was nothing to stop, and it has said why.
            if (!result.IsWritten && result.Status != AuditAppendStatus.NotReady)
            {
                Log(string.Create(CultureInfo.InvariantCulture, $"gateway_stop was not written ({result.Status})"));
            }
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            Log(string.Create(CultureInfo.InvariantCulture, $"gateway_stop was not written within {StopEntryTimeout.TotalSeconds} s"));
        }
    }

    private void Log(string message)
    {
        try
        {
            _log.WriteLine(_logPrefix + message);
        }
        catch (Exception)
        {
            // Logging never stops the shutdown.
        }
    }
}
