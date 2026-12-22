namespace Gravenward.Core.Policy;

/// <summary>One allow or deny rule (POL-3, POL-4, POL-5).</summary>
public sealed class PolicyRule
{
    internal PolicyRule()
    {
    }

    /// <summary>The rule's ID, unique across routes and rules.</summary>
    public required string Id { get; init; }

    /// <summary>Allow or deny.</summary>
    public required RuleEffect Effect { get; init; }

    /// <summary>HTTP methods in upper case, or null when the rule does not match on method.</summary>
    public IReadOnlySet<string>? Methods { get; init; }

    /// <summary>The path pattern as written in the file, or null when the rule does not match on path.</summary>
    public string? Path { get; init; }

    /// <summary>SOAP operation names (compared case-sensitively), or null when the rule does not match on operation.</summary>
    public IReadOnlyList<string>? SoapOperations { get; init; }

    /// <summary>True when the rule is <c>public: true</c> (IDN-7). Only allow rules can be public.</summary>
    public bool IsPublic { get; init; }

    /// <summary>The conditions the caller must meet, or null when the rule has no <c>require</c>.</summary>
    public RuleRequirement? Requirement { get; init; }
}
