using System.Net;
using Gravenward.Core.Decisions;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// How one main-port request ended: what the completion entry (T13) is written from. Holds no header, body or query
/// values.
/// </summary>
internal sealed class RequestOutcome
{
    public const string Allowed = "allowed";

    public required string RequestId { get; init; }

    /// <summary>RTE-6, RTE-19. Null only when the peer address is unknown.</summary>
    public required IPAddress? SourceIp { get; init; }

    /// <summary>Null when the request was refused before the decision engine ran (RTE-16, POL-7 on the raw target).</summary>
    public required Decision? Decision { get; init; }

    /// <summary>
    /// <see cref="Allowed"/> when the older system's response was passed on in full; otherwise the reason code of section
    /// 7.4 (a deny, or a forwarding failure such as <c>upstream_timeout</c>). Null when the caller went away first.
    /// </summary>
    public required string? Reason { get; init; }

    /// <summary>The older system's status code, once its response headers arrived.</summary>
    public required int? UpstreamStatus { get; init; }

    public required TimeSpan Duration { get; init; }
}

/// <summary>Receives every <see cref="RequestOutcome"/>. The audit writer replaces the default, which drops them.</summary>
internal interface IRequestOutcomeSink
{
    void Record(RequestOutcome outcome);
}

internal sealed class NoRequestOutcomes : IRequestOutcomeSink
{
    public void Record(RequestOutcome outcome)
    {
    }
}
