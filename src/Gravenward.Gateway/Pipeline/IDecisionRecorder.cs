namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// Section 4 steps 5 and 7: the audit entries of a main-port request. The gateway's audit writer
/// (<see cref="Auditing.AuditRecorder"/>) is the only implementation outside tests.
/// </summary>
internal interface IDecisionRecorder
{
    /// <summary>
    /// Hands over the decision entry of an allow (AUD-9). It returns once the entry is queued for writing or refused,
    /// never waiting for the write itself, so that a stop can tell whether a completion entry may follow it (OPS-3). The
    /// request is forwarded only once <see cref="AllowHandOver.Result"/> says the entry was written. An exception while
    /// the entry is built (NFR-2) is thrown from here and answered with 503 <c>internal_error</c>.
    /// </summary>
    AllowHandOver RecordAllow(DecisionRecord decision);

    /// <summary>
    /// Hands over the decision entry of a deny and does not wait: a deny keeps its own answer whatever becomes of the
    /// entry, which may be dropped while the audit queue is 90% full (section 7.7). Does not throw.
    /// </summary>
    void RecordDeny(DecisionRecord decision);

    /// <summary>
    /// Hands over the completion entry of a forwarded request, after its decision entry, and does not wait. Does not
    /// throw.
    /// </summary>
    void RecordCompletion(CompletionRecord completion);
}

/// <summary>What became of an allow's decision entry.</summary>
internal enum DecisionEntryResult
{
    Written,

    /// <summary>The writer cannot write now: 503 <c>audit_unavailable</c> (AUD-9).</summary>
    NotWritten,

    /// <summary>The entry has no canonical form, a fault of the gateway's own: 503 <c>internal_error</c> (NFR-2).</summary>
    Invalid,
}

/// <summary>An allow's decision entry, once handed over (<see cref="IDecisionRecorder.RecordAllow"/>).</summary>
internal sealed class AllowHandOver
{
    public AllowHandOver(bool queued, Task<DecisionEntryResult> result)
    {
        ArgumentNullException.ThrowIfNull(result);
        Queued = queued;
        Result = result;
    }

    /// <summary>
    /// True when the entry is queued or already written, so that any entry handed over after it is written after it;
    /// false when it was refused, and <see cref="Result"/> has then completed.
    /// </summary>
    public bool Queued { get; }

    /// <summary>Completes once the entry is written or refused. A fault (NFR-2) is an exception.</summary>
    public Task<DecisionEntryResult> Result { get; }

    public static AllowHandOver Refused(DecisionEntryResult result) => new(queued: false, Task.FromResult(result));

    public static AllowHandOver Written() => new(queued: true, Task.FromResult(DecisionEntryResult.Written));
}
