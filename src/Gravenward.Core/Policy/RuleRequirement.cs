namespace Gravenward.Core.Policy;

/// <summary>
/// POL-5. Every condition that is set must be met; within one list, any one value is enough. At least one is always set.
/// </summary>
public sealed class RuleRequirement
{
    internal RuleRequirement()
    {
    }

    public IReadOnlyList<string>? Roles { get; init; }

    public IReadOnlyList<string>? Scopes { get; init; }

    /// <summary>Compared with the caller's client value from the claims mapping.</summary>
    public IReadOnlyList<string>? Clients { get; init; }

    /// <summary>An issuer name from this file, not a URL.</summary>
    public string? Issuer { get; init; }
}
