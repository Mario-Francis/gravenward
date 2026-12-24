using Xunit.v3;

namespace Gravenward.SecurityTests;

/// <summary>
/// Tags a test with the stable ID of the TST-6 case it covers (<c>SecurityCases</c>, docs/security-tests.md), as
/// the trait <c>TST-6=&lt;id&gt;</c>, so one case's tests can be run with <c>--filter-trait "TST-6=P7-12"</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
public sealed class SecurityCaseAttribute(string id) : Attribute, ITraitAttribute
{
    public const string TraitName = "TST-6";

    public string Id { get; } = id;

    public IReadOnlyCollection<KeyValuePair<string, string>> GetTraits() => [new(TraitName, Id)];
}
