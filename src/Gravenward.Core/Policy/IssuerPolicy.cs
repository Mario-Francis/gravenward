namespace Gravenward.Core.Policy;

/// <summary>One trusted token issuer (IDN-5).</summary>
public sealed class IssuerPolicy
{
    internal IssuerPolicy()
    {
    }

    /// <summary>The issuer's name in this file. Rules refer to it with <c>require.issuer</c>.</summary>
    public required string Name { get; init; }

    /// <summary>The OIDC authority (issuer URL), absolute http or https.</summary>
    public required Uri Authority { get; init; }

    /// <summary>Accepted audiences. Never empty.</summary>
    public required IReadOnlyList<string> Audiences { get; init; }

    /// <summary>Which token claims hold the caller's identity, with IDN-6 defaults filled in.</summary>
    public required ClaimMapping Claims { get; init; }
}
