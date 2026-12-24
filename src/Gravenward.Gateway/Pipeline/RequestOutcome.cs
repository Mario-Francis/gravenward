using System.Net;
using Gravenward.Core.Decisions;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// How one main-port request ended, for telemetry (T16); the audit entries are <see cref="DecisionRecord"/> and
/// <see cref="CompletionRecord"/>. Holds no header, body or query values.
/// </summary>
internal sealed class RequestOutcome
{
    public const string Allowed = "allowed";

    public required string RequestId { get; init; }

    /// <summary>RTE-6, RTE-19. Null when the peer address is unknown, or a fault came before it was worked out (NFR-2).</summary>
    public required IPAddress? SourceIp { get; init; }

    /// <summary>
    /// The decision engine's decision; null when the request was refused before it ran (RTE-16, or a fault in the steps
    /// before it). An allow can still end in a refusal of the gateway's own, such as 413 for a <c>Content-Length</c> over
    /// the limit (RTE-9) or 503 <c>audit_unavailable</c> (AUD-9): <see cref="Reason"/> says how it ended.
    /// </summary>
    public required Decision? Decision { get; init; }

    /// <summary>
    /// <see cref="Allowed"/> when the older system's response was passed on in full; otherwise the reason code of section
    /// 7.4 (a deny, a forwarding failure such as <c>upstream_timeout</c>, or <c>shutdown_aborted</c> for a request a stop
    /// aborted). Null when the caller went away first.
    /// </summary>
    public required string? Reason { get; init; }

    /// <summary>The older system's status code, once its response headers arrived.</summary>
    public required int? UpstreamStatus { get; init; }

    /// <summary>
    /// <c>allow</c> or <c>deny</c>, as the request's decision entry has it: <c>allow</c> only when the allow was
    /// handed to the writer. An allow the writer refused, answered 503 <c>audit_unavailable</c>, has no decision entry,
    /// and is a <c>deny</c> here, as the gateway refused it (AUD-9).
    /// </summary>
    public required string AuditDecision { get; init; }

    /// <summary>The issuer's name in the policy file, once a token selected one (IDN-11).</summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// The status code sent to the caller; null when no response was sent, as the connection was closed, or when the
    /// gateway aborted a response that had started, as the older system's status was then not the answer.
    /// </summary>
    public int? ResponseStatus { get; init; }

    public required TimeSpan Duration { get; init; }
}

/// <summary>
/// Receives every <see cref="RequestOutcome"/>, after the response has ended. Every one registered is called, the
/// metrics' own (<see cref="Telemetry.TelemetryOutcomeSink"/>) among them; one that throws is skipped.
/// </summary>
internal interface IRequestOutcomeSink
{
    void Record(RequestOutcome outcome);
}
