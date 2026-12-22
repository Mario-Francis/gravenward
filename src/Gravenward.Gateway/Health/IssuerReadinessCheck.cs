using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Health;

/// <summary>OPS-2, OPS-6: ready once every issuer has loaded once; later refresh failures do not change it.</summary>
internal sealed class IssuerReadinessCheck : IReadinessCheck
{
    private readonly IssuerRegistry _registry;

    public IssuerReadinessCheck(IssuerRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        _registry = registry;
    }

    public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(_registry.AllLoaded);
}
