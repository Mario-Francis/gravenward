using System.Diagnostics;
using Gravenward.Core;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-1, TEL-2: the gateway's one <see cref="ActivitySource"/> and meter name, and the names of the attributes its
/// spans and metrics carry. Telemetry names the route ID, rule ID and SOAP operation only: never a request path, query
/// value, token or body (AUD-11, section 8).
/// </summary>
internal static class GatewayTelemetry
{
    /// <summary>The name of the activity source and of the meter.</summary>
    public const string Name = "Gravenward.Gateway";

    /// <summary>The runtime's own meter (GC, thread pool, exceptions), exported beside the gateway's.</summary>
    public const string RuntimeMeterName = "System.Runtime";

    public const string RequestIdAttribute = "gravenward.request_id";
    public const string RouteIdAttribute = "gravenward.route_id";
    public const string DecisionAttribute = "gravenward.decision";
    public const string ReasonAttribute = "gravenward.reason";
    public const string RuleIdAttribute = "gravenward.rule_id";
    public const string IssuerAttribute = "gravenward.issuer";
    public const string SoapOperationAttribute = "gravenward.soap.operation";
    public const string UpstreamOutcomeAttribute = "gravenward.upstream.outcome";
    public const string AuditOperationAttribute = "gravenward.audit.operation";

    public const string HttpRequestMethodAttribute = "http.request.method";
    public const string HttpResponseStatusCodeAttribute = "http.response.status_code";
    public const string ServerAddressAttribute = "server.address";
    public const string ServerPortAttribute = "server.port";
    public const string UrlSchemeAttribute = "url.scheme";
    public const string ErrorTypeAttribute = "error.type";

    /// <summary>The method of a span's name and attribute for one that is not a standard HTTP method.</summary>
    public const string OtherMethod = "_OTHER";

    public static ActivitySource ActivitySource { get; } = new(Name, BuildInfo.Version);

    /// <summary>
    /// The method as the OpenTelemetry HTTP conventions name it: one of the standard methods, case as sent, or
    /// <see cref="OtherMethod"/>, so that a caller cannot put text of its own into a span's name.
    /// </summary>
    public static string NormalizedMethod(string? method) => method switch
    {
        "GET" or "HEAD" or "POST" or "PUT" or "DELETE" or "CONNECT" or "OPTIONS" or "TRACE" or "PATCH" => method,
        _ => OtherMethod,
    };
}
