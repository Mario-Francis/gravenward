using Gravenward.Core.Policy;

namespace Gravenward.Gateway.Tokens;

/// <summary>IDN-12 startup check.</summary>
internal static class IssuerSecurity
{
    public const string HttpIssuersWarning =
        "warning: GRAVENWARD_ALLOW_HTTP_ISSUERS=true allows http:// issuer authorities; use it only for demos and tests";

    /// <returns>Null when every authority is allowed; otherwise the problem with the first one that is not.</returns>
    public static string? Check(GatewayPolicy policy, GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        if (settings.AllowHttpIssuers)
        {
            return null;
        }

        foreach (var issuer in policy.Issuers)
        {
            if (!UsesHttps(issuer))
            {
                return $"issuer '{issuer.Name}' authority must use https:// ({GatewaySettings.AllowHttpIssuersVariable} is not true)";
            }
        }

        return null;
    }

    public static bool UsesHttps(IssuerPolicy issuer)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        return issuer.Authority.Scheme == Uri.UriSchemeHttps;
    }
}
