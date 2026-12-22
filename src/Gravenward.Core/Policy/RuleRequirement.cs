namespace Gravenward.Core.Policy;

/// <summary>
/// The <c>require</c> block of a rule (POL-5). Every condition that is set must be met;
/// within one list, any one value is enough. At least one condition is always set.
/// </summary>
public sealed class RuleRequirement
{
    internal RuleRequirement()
    {
    }

    /// <summary>Roles, any one of which the caller must have, or null.</summary>
    public IReadOnlyList<string>? Roles { get; init; }

    /// <summary>Scopes, any one of which the caller must have, or null.</summary>
    public IReadOnlyList<string>? Scopes { get; init; }

    /// <summary>Client IDs, one of which must equal the caller's client value, or null.</summary>
    public IReadOnlyList<string>? Clients { get; init; }

    /// <summary>The name of an issuer in this file that must have issued the token, or null.</summary>
    public string? Issuer { get; init; }
}
