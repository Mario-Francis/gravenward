namespace Gravenward.Core.Policy;

/// <summary>RTE-1, section 6.1.</summary>
public sealed class RoutePolicy
{
    /// <summary>RTE-8.</summary>
    public const int DefaultTimeoutSeconds = 30;

    /// <summary>RTE-9.</summary>
    public const int DefaultMaxBodyMb = 10;

    internal RoutePolicy()
    {
    }

    /// <summary>Unique across routes and rules.</summary>
    public required string Id { get; init; }

    /// <summary>Lower case, or null to match any host.</summary>
    public string? Host { get; init; }

    /// <summary>As written in the file.</summary>
    public required string PathPrefix { get; init; }

    public required Uri Upstream { get; init; }

    /// <summary>PEM file of CA certificates trusted for this upstream (RTE-7), as written in the file.</summary>
    public string? UpstreamCaFile { get; init; }

    public required RouteProtocol Protocol { get; init; }

    /// <summary>RTE-8.</summary>
    public required int TimeoutSeconds { get; init; }

    /// <summary>RTE-9.</summary>
    public required int MaxBodyMb { get; init; }

    /// <summary>1 MB is 1,048,576 bytes.</summary>
    public long MaxBodyBytes => MaxBodyMb * 1024L * 1024L;

    /// <summary>Whether the <c>Authorization</c> header is forwarded (RTE-4).</summary>
    public required bool ForwardToken { get; init; }

    /// <summary>POL-8.</summary>
    public required bool CaseSensitivePaths { get; init; }

    /// <summary>Turns off the POL-7 8.3 short-name check.</summary>
    public required bool AllowTildeDigit { get; init; }

    /// <summary>Never empty.</summary>
    public required IReadOnlyList<PolicyRule> Rules { get; init; }
}
