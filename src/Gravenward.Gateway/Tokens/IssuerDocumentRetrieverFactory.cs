using Gravenward.Core.Policy;
using Microsoft.IdentityModel.Protocols;

namespace Gravenward.Gateway.Tokens;

/// <summary>Gives the document retriever for one issuer's discovery document and keys. Tests supply an in-memory one.</summary>
internal delegate IDocumentRetriever IssuerDocumentRetrieverFactory(IssuerPolicy issuer);

internal static class IssuerDocumentRetrievers
{
    // The same limits as the JwtBearer handler's own backchannel.
    private static readonly HttpClient _httpClient = new(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
    {
        Timeout = TimeSpan.FromMinutes(1),
        MaxResponseContentBufferSize = 10 * 1024 * 1024,
    };

    /// <summary>
    /// Fetches over HTTP. An https authority requires https for every document it points to, including the JWKS (IDN-12).
    /// </summary>
    public static IssuerDocumentRetrieverFactory Http { get; } =
        issuer => new HttpDocumentRetriever(_httpClient) { RequireHttps = IssuerSecurity.UsesHttps(issuer) };
}
