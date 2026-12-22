namespace Gravenward.Core.Policy;

/// <summary>POL-3, POL-4, POL-5.</summary>
public sealed class PolicyRule
{
    internal PolicyRule()
    {
    }

    /// <summary>Unique across routes and rules.</summary>
    public required string Id { get; init; }

    public required RuleEffect Effect { get; init; }

    /// <summary>Upper case, or null when the rule does not match on method.</summary>
    public IReadOnlySet<string>? Methods { get; init; }

    /// <summary>As written in the file, or null when the rule does not match on path.</summary>
    public string? Path { get; init; }

    /// <summary>Compared case-sensitively; null when the rule does not match on operation.</summary>
    public IReadOnlyList<string>? SoapOperations { get; init; }

    /// <summary>IDN-7. Only allow rules can be public.</summary>
    public bool IsPublic { get; init; }

    public RuleRequirement? Requirement { get; init; }
}
