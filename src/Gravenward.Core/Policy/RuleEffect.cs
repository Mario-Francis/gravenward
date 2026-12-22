namespace Gravenward.Core.Policy;

/// <summary>What a matching rule does (POL-3).</summary>
public enum RuleEffect
{
    /// <summary>The rule allows the request.</summary>
    Allow,

    /// <summary>The rule denies the request. Deny wins over allow.</summary>
    Deny,
}
