using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Health;

/// <summary>OPS-2: ready while the audit lock is held and the last write to the folder succeeded.</summary>
internal sealed class AuditReadinessCheck : IReadinessCheck
{
    private readonly AuditWriter _writer;

    public AuditReadinessCheck(AuditWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        _writer = writer;
    }

    public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken) => ValueTask.FromResult(_writer.State.IsReady);
}
