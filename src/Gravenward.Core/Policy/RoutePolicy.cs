namespace Gravenward.Core.Policy;

/// <summary>One route: which requests it takes, where they go, and its rules (RTE-1, section 6.1).</summary>
public sealed class RoutePolicy
{
    /// <summary>Upstream timeout when the route sets none (RTE-8).</summary>
    public const int DefaultTimeoutSeconds = 30;

    /// <summary>Body size limit in MB when the route sets none (RTE-9).</summary>
    public const int DefaultMaxBodyMb = 10;

    internal RoutePolicy()
    {
    }

    /// <summary>The route's ID, unique across routes and rules.</summary>
    public required string Id { get; init; }

    /// <summary>The exact host name to match, in lower case, or null to match any host.</summary>
    public string? Host { get; init; }

    /// <summary>The path prefix to match, as written in the file.</summary>
    public required string PathPrefix { get; init; }

    /// <summary>Where allowed requests are forwarded.</summary>
    public required Uri Upstream { get; init; }

    /// <summary>Path of a PEM file of CA certificates trusted for this upstream (RTE-7), as written in the file, or null.</summary>
    public string? UpstreamCaFile { get; init; }

    /// <summary>HTTP or SOAP.</summary>
    public required RouteProtocol Protocol { get; init; }

    /// <summary>Upstream timeout in seconds (RTE-8).</summary>
    public required int TimeoutSeconds { get; init; }

    /// <summary>Body size limit in MB as written in the file (RTE-9).</summary>
    public required int MaxBodyMb { get; init; }

    /// <summary>Body size limit in bytes, taking 1 MB as 1,048,576 bytes.</summary>
    public long MaxBodyBytes => MaxBodyMb * 1024L * 1024L;

    /// <summary>Whether the <c>Authorization</c> header is forwarded (RTE-4).</summary>
    public required bool ForwardToken { get; init; }

    /// <summary>Whether paths on this route match case-sensitively (POL-8).</summary>
    public required bool CaseSensitivePaths { get; init; }

    /// <summary>True when the route turns off the POL-7 8.3 short-name check (<c>allow_tilde_digit: true</c>). Default false.</summary>
    public required bool AllowTildeDigit { get; init; }

    /// <summary>The route's rules, in file order. Never empty.</summary>
    public required IReadOnlyList<PolicyRule> Rules { get; init; }
}
