using Gravenward.Core.Decisions;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// Section 4 step 5 and AUD-9: the decision entry is handed over after the decision and before the request is forwarded
/// or refused. The audit writer (T13) replaces the default, which records nothing.
/// </summary>
internal interface IDecisionRecorder
{
    /// <returns>
    /// False, or an exception, when the entry was not accepted: an allowed request is then not forwarded but answered with
    /// 503 <c>audit_unavailable</c>, and a denied one keeps its deny.
    /// </returns>
    ValueTask<bool> TryRecordAsync(GatewayRequest request, Decision decision, CancellationToken cancellationToken);
}

internal sealed class NoDecisionRecorder : IDecisionRecorder
{
    public ValueTask<bool> TryRecordAsync(GatewayRequest request, Decision decision, CancellationToken cancellationToken) =>
        ValueTask.FromResult(true);
}
