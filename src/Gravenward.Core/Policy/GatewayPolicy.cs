namespace Gravenward.Core.Policy;

/// <summary>A policy file that passed every load-time check (POL-1, POL-9). Created only by <see cref="PolicyLoader"/>.</summary>
public sealed class GatewayPolicy
{
    internal GatewayPolicy()
    {
    }

    /// <summary>The path the policy was loaded from, as given to the loader.</summary>
    public required string FilePath { get; init; }

    /// <summary>SHA-256 of the file's raw bytes as 64 lowercase hex characters (the audit log's <c>policy_hash</c>, AUD-5).</summary>
    public required string Sha256 { get; init; }

    /// <summary>Trusted token issuers, in file order. May be empty.</summary>
    public required IReadOnlyList<IssuerPolicy> Issuers { get; init; }

    /// <summary>Routes, in file order. Never empty.</summary>
    public required IReadOnlyList<RoutePolicy> Routes { get; init; }
}
