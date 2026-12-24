using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Auditing;

/// <summary>
/// The pipeline's audit entries, handed to the <see cref="AuditWriter"/> (section 7.7). An allow waits for its decision
/// entry (AUD-9); a deny's decision entry and every completion entry are handed over without waiting, and one that is not
/// written, or could not even be built, is reported on the operating log, without its contents: the first of a run, then
/// how many once one is written again. A deny's entry may be dropped while the queue is 90% full, so that denies cannot crowd out allowed requests; the
/// writer counts the drops in a <c>denies_dropped</c> entry, and the first drop of a run is noted here.
/// </summary>
internal sealed partial class AuditRecorder : IDecisionRecorder
{
    private readonly AuditWriter _writer;
    private readonly string _policyHash;
    private readonly ILogger _logger;
    private long _notWritten;
    private int _dropNoted;

    public AuditRecorder(AuditWriter writer, GatewayPolicy policy, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(logger);
        _writer = writer;
        _policyHash = policy.Sha256;
        _logger = logger;
    }

    /// <summary>
    /// Runs as each decision entry is built: NFR-2 fault injection, and, for an allow, a point at which a test can let a
    /// stop come while the entry is being handed over (OPS-3).
    /// </summary>
    internal Action<DecisionRecord>? FaultHook { get; init; }

    public AllowHandOver RecordAllow(DecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        FaultHook?.Invoke(decision);
        var entry = AuditEntries.Decision(decision, _policyHash);

        // Queued without the request's token, so that the entry is queued or refused here whatever becomes of the caller;
        // the pipeline waits for the result with the token.
        var append = _writer.AppendAsync(entry, CancellationToken.None).AsTask();
        var queued = !append.IsCompleted || (append.IsCompletedSuccessfully && append.Result.IsWritten);
        return new AllowHandOver(queued, ResultAsync(append));
    }

    public void RecordDeny(DecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ValueTask<AuditAppendResult> append;
        try
        {
            FaultHook?.Invoke(decision);
            append = _writer.AppendDroppableAsync(AuditEntries.Decision(decision, _policyHash), CancellationToken.None);
        }
        catch (Exception ex)
        {
            ReportFault(ex, AuditEntries.DecisionType);
            return;
        }

        Observe(append, AuditEntries.DecisionType);
    }

    public void RecordCompletion(CompletionRecord completion)
    {
        ArgumentNullException.ThrowIfNull(completion);
        ValueTask<AuditAppendResult> append;
        try
        {
            append = _writer.AppendAsync(AuditEntries.Completion(completion), CancellationToken.None);
        }
        catch (Exception ex)
        {
            ReportFault(ex, AuditEntries.CompletionType);
            return;
        }

        Observe(append, AuditEntries.CompletionType);
    }

    private static async Task<DecisionEntryResult> ResultAsync(Task<AuditAppendResult> append)
    {
        var result = await append;
        return result.Status switch
        {
            AuditAppendStatus.Written => DecisionEntryResult.Written,
            AuditAppendStatus.InvalidEntry => DecisionEntryResult.Invalid,
            _ => DecisionEntryResult.NotWritten,
        };
    }

    private void Observe(ValueTask<AuditAppendResult> append, string type)
    {
        if (append.IsCompletedSuccessfully)
        {
            Report(append.Result, type);
        }
        else
        {
            _ = ObserveAsync(append, type);
        }
    }

    private async Task ObserveAsync(ValueTask<AuditAppendResult> append, string type)
    {
        AuditAppendResult result;
        try
        {
            result = await append;
        }
        catch (Exception ex)
        {
            ReportFault(ex, type);
            return;
        }

        Report(result, type);
    }

    // An entry that could not be built or handed over: counted with those not written, and named by the exception's type
    // only, as its message may hold the entry's contents.
    private void ReportFault(Exception exception, string type)
    {
        if (Interlocked.Increment(ref _notWritten) == 1)
        {
            if (_logger.IsEnabled(LogLevel.Warning))
            {
                LogNotWritten(_logger, type, exception.GetType().Name);
            }
        }
    }

    private void Report(AuditAppendResult result, string type)
    {
        if (result.Status == AuditAppendStatus.Dropped)
        {
            if (Interlocked.Exchange(ref _dropNoted, 1) == 0)
            {
                LogDeniesDropped(_logger);
            }

            return;
        }

        if (result.IsWritten)
        {
            var missed = Interlocked.Exchange(ref _notWritten, 0);
            if (missed > 0)
            {
                LogWrittenAgain(_logger, missed);
            }

            return;
        }

        if (Interlocked.Increment(ref _notWritten) == 1)
        {
            if (_logger.IsEnabled(LogLevel.Warning))
            {
                LogNotWritten(_logger, type, result.Status.ToString());
            }
        }
    }

    [LoggerMessage(EventId = 1, EventName = "audit_entry_not_written", Level = LogLevel.Warning,
        Message = "a {Type} entry was not written ({Problem}); more are counted until one is written (AUD-9)")]
    private static partial void LogNotWritten(ILogger logger, string type, string problem);

    [LoggerMessage(EventId = 2, EventName = "audit_denies_dropped", Level = LogLevel.Warning,
        Message = "deny entries are dropped while the audit queue is at least 90% full; the writer records how many in "
            + "a denies_dropped entry (section 7.7)")]
    private static partial void LogDeniesDropped(ILogger logger);

    [LoggerMessage(EventId = 3, EventName = "audit_entries_written_again", Level = LogLevel.Warning,
        Message = "entries are written again; {Missed} decision or completion entries handed over without waiting were "
            + "not written (AUD-9)")]
    private static partial void LogWrittenAgain(ILogger logger, long missed);
}
