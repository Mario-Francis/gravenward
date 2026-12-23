using Gravenward.Core.Decisions;
using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// What the <c>decision</c> entry of one main-port request records (sections 7.1 and 7.2). Every main-port request has
/// exactly one, allow or deny, including the refusals the pipeline makes itself (RTE-16, RTE-9, NFR-2). Holds no header,
/// body, query or token values (AUD-11).
/// </summary>
internal sealed class DecisionRecord
{
    public required string RequestId { get; init; }

    /// <summary>From a valid incoming <c>traceparent</c> only.</summary>
    public string? TraceId { get; init; }

    /// <summary>Null when no route was chosen.</summary>
    public string? RouteId { get; init; }

    public string? Method { get; init; }

    /// <summary>The decoded path used for matching, never the query string (AUD-11).</summary>
    public string? Path { get; init; }

    /// <summary>The SOAP operation, once the body was read.</summary>
    public string? Operation { get; init; }

    /// <summary>Null when no token was checked and no public rule allowed the request.</summary>
    public AuditCaller? Caller { get; init; }

    /// <summary>RTE-6, RTE-19; null when the peer address is unknown.</summary>
    public string? SourceIp { get; init; }

    public required bool IsAllowed { get; init; }

    /// <summary><c>allowed</c>, or a reason code of section 7.4.</summary>
    public required string Reason { get; init; }

    /// <summary>The rule that decided an allow or an explicit deny.</summary>
    public string? RuleId { get; init; }
}

/// <summary>What the <c>completion</c> entry of one forwarded request records (section 7.2).</summary>
internal sealed class CompletionRecord
{
    public required string RequestId { get; init; }

    public string? TraceId { get; init; }

    public string? RouteId { get; init; }

    public string? Method { get; init; }

    public string? Path { get; init; }

    public string? Operation { get; init; }

    /// <summary>The older system's status code; null when no response came from it.</summary>
    public int? UpstreamStatus { get; init; }

    /// <summary>Whole milliseconds from the start of the request to the end of its response.</summary>
    public required long DurationMs { get; init; }

    /// <summary>
    /// <see cref="RequestOutcome.Allowed"/> when the response was passed on in full, otherwise why not:
    /// <c>upstream_error</c>, <c>upstream_timeout</c>, <c>body_too_large</c>, <c>internal_error</c>,
    /// <see cref="CompletionReasons.ClientAborted"/> or <see cref="CompletionReasons.ShutdownAborted"/>.
    /// </summary>
    public required string Reason { get; init; }
}

/// <summary>The reasons of section 7.4 that are audit only: no response is sent with them.</summary>
internal static class CompletionReasons
{
    /// <summary>
    /// The caller went away before its request ended: in a completion entry, or in the deny of a request that had handed
    /// over no decision entry yet.
    /// </summary>
    public const string ClientAborted = "client_aborted";

    /// <summary>
    /// OPS-3: the request was still running when a stop's 30 seconds for requests in flight were up, so it was aborted;
    /// in its completion entry, or in the deny of a request that had handed over no decision entry yet.
    /// </summary>
    public const string ShutdownAborted = "shutdown_aborted";
}

/// <summary>
/// The <c>caller</c> of a decision entry: <see cref="Anonymous"/> for a public allow (IDN-7), the signed-in caller, or
/// only the issuer when the token failed after its issuer was chosen (IDN-11). A token without a subject still signs
/// the caller in: <see cref="Subject"/> is then null, never "anonymous".
/// </summary>
internal sealed class AuditCaller
{
    private AuditCaller(bool isAnonymous, string? issuer, string? subject, string? client, IReadOnlyList<string> roles, IReadOnlyList<string> scopes)
    {
        IsAnonymous = isAnonymous;
        Issuer = issuer;
        Subject = subject;
        Client = client;
        Roles = roles;
        Scopes = scopes;
    }

    public static AuditCaller Anonymous { get; } = new(isAnonymous: true, null, null, null, [], []);

    public bool IsAnonymous { get; }

    /// <summary>The issuer's name in the policy file.</summary>
    public string? Issuer { get; }

    public string? Subject { get; }

    public string? Client { get; }

    public IReadOnlyList<string> Roles { get; }

    public IReadOnlyList<string> Scopes { get; }

    /// <param name="check">The token check the decision was made with, if a token was checked.</param>
    public static AuditCaller? For(Decision decision, TokenCheck? check)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (decision.Caller is { } caller)
        {
            return caller.IsAnonymous
                ? Anonymous
                : SignedIn(caller.Issuer, caller.Subject, caller.Client, caller.Roles, caller.Scopes);
        }

        return check?.IssuerName is { } issuer ? IssuerOnly(issuer) : null;
    }

    public static AuditCaller SignedIn(string issuer, string? subject, string? client, IReadOnlyList<string> roles, IReadOnlyList<string> scopes)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentNullException.ThrowIfNull(roles);
        ArgumentNullException.ThrowIfNull(scopes);
        return new AuditCaller(isAnonymous: false, issuer, subject, client, roles, scopes);
    }

    /// <summary>A token that failed once its issuer was chosen: only the issuer is known.</summary>
    public static AuditCaller IssuerOnly(string issuer) => SignedIn(issuer, null, null, [], []);
}
