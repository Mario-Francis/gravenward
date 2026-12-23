using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// Keeps every <see cref="RequestOutcome"/>. An outcome is recorded after the response ends, so a test may see the
/// response first and has to wait for it. The audit entries themselves are read with <see cref="AuditLog"/>.
/// </summary>
internal sealed class RecordingOutcomes : IRequestOutcomeSink
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    private readonly List<RequestOutcome> _all = [];

    public void Record(RequestOutcome outcome)
    {
        lock (_all)
        {
            _all.Add(outcome);
        }
    }

    public async Task<RequestOutcome> WaitForAsync(string requestId, CancellationToken cancellationToken)
    {
        return await WaitForAsync(outcome => string.Equals(outcome.RequestId, requestId, StringComparison.Ordinal), cancellationToken);
    }

    /// <summary>The first outcome that matches, waiting up to 15 seconds for it.</summary>
    public async Task<RequestOutcome> WaitForAsync(Func<RequestOutcome, bool> match, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (true)
        {
            lock (_all)
            {
                var found = _all.Find(outcome => match(outcome));
                if (found is not null)
                {
                    return found;
                }
            }

            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException("No matching request outcome was recorded.");
            }

            await Task.Delay(20, cancellationToken);
        }
    }
}
