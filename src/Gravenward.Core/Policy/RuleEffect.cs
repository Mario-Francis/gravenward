namespace Gravenward.Core.Policy;

public enum RuleEffect
{
    Allow,

    /// <summary>Deny wins over allow (POL-3).</summary>
    Deny,
}
