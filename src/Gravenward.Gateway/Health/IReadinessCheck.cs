namespace Gravenward.Gateway.Health;

/// <summary>
/// One part of OPS-2 readiness. The policy needs no check: the gateway does not start without it. The audit checks
/// (lock held, folder writable) register here too.
/// </summary>
internal interface IReadinessCheck
{
    /// <summary>A check that throws counts as not ready.</summary>
    ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken);
}
