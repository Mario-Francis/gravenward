using Gravenward.Audit.Writing;

namespace Gravenward.Gateway.Auditing;

/// <summary>
/// Starts the audit writer in the background when the host starts, so the health port answers while it waits for the
/// lock (AUD-13), and stops it when the host stops: queued entries are written and forced to disk (OPS-3) and the lock
/// is released.
/// </summary>
internal sealed class AuditStartup : IHostedService
{
    private readonly AuditWriter _writer;

    public AuditStartup(AuditWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        _writer = writer;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _writer.Start();
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _writer.DisposeAsync().AsTask().WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // The host's shutdown time ran out; the container disposes the writer too.
        }
    }
}
