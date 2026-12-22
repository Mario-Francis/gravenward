namespace Gravenward.Core.Policy;

/// <summary>A policy file that passed every load-time check (POL-9).</summary>
public sealed class GatewayPolicy
{
    internal GatewayPolicy()
    {
    }

    public required string FilePath { get; init; }

    /// <summary>SHA-256 of the raw bytes, lowercase hex (the audit log's <c>policy_hash</c>, AUD-5).</summary>
    public required string Sha256 { get; init; }

    /// <summary>May be empty.</summary>
    public required IReadOnlyList<IssuerPolicy> Issuers { get; init; }

    /// <summary>Never empty.</summary>
    public required IReadOnlyList<RoutePolicy> Routes { get; init; }
}
