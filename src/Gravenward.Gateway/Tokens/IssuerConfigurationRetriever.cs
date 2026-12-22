using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Gravenward.Gateway.Tokens;

/// <summary>
/// Wraps the OpenID Connect retriever so the issuer's state sees the end of every load and refresh, including the
/// background refreshes that <see cref="ConfigurationManager{T}"/> runs and whose failures it otherwise hides (OPS-6).
/// </summary>
internal sealed class IssuerConfigurationRetriever : IConfigurationRetriever<OpenIdConnectConfiguration>
{
    private readonly IssuerState _state;

    public IssuerConfigurationRetriever(IssuerState state)
    {
        _state = state;
    }

    public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(string address, IDocumentRetriever retriever, CancellationToken cancel)
    {
        _state.OnRetrievalStarted();
        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await OpenIdConnectConfigurationRetriever.GetAsync(address, retriever, cancel);
        }
        catch
        {
            _state.OnRetrievalEnded(null);
            throw;
        }

        // A document that cannot select (IDN-11) or verify any token is a failed load, so cached keys stay in use.
        if (string.IsNullOrEmpty(configuration.Issuer) || configuration.SigningKeys.Count == 0)
        {
            _state.OnRetrievalEnded(null);
            throw new InvalidOperationException("the discovery document has no issuer value or no signing keys");
        }

        _state.OnRetrievalEnded(configuration);
        return configuration;
    }
}
