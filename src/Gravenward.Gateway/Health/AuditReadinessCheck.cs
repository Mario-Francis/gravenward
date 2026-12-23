using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Health;

/// <summary>
/// OPS-2: ready while the audit lock is held, the last write, sync and write check of the folder succeeded (or the
/// writer has recovered since, AUD-9), and the queue has not been left full (section 7.5).
/// </summary>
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
