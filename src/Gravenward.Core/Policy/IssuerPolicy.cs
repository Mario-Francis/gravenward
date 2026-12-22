namespace Gravenward.Core.Policy;

/// <summary>IDN-5.</summary>
public sealed class IssuerPolicy
{
    internal IssuerPolicy()
    {
    }

    /// <summary>Rules refer to it with <c>require.issuer</c>.</summary>
    public required string Name { get; init; }

    public required Uri Authority { get; init; }

    /// <summary>Never empty.</summary>
    public required IReadOnlyList<string> Audiences { get; init; }

    /// <summary>IDN-6 defaults filled in for keys the file leaves out.</summary>
    public required ClaimMapping Claims { get; init; }
}
