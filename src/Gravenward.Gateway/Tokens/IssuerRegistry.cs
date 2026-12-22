using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using Gravenward.Core.Policy;

namespace Gravenward.Gateway.Tokens;

/// <summary>All configured issuers, and the IDN-11 lookup from a token's <c>iss</c> to one of them.</summary>
internal sealed class IssuerRegistry
{
    private readonly IssuerState[] _issuers;
    private readonly Lock _gate = new();

    // Replaced, never changed, so lookups need no lock.
    private volatile Dictionary<string, IssuerState> _byDiscoveryIssuer = new(StringComparer.Ordinal);

    public IssuerRegistry(
        GatewayPolicy policy,
        GatewaySettings settings,
        IssuerDocumentRetrieverFactory documentRetrievers,
        IssuerKeyMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(documentRetrievers);
        ArgumentNullException.ThrowIfNull(metrics);

        _issuers = new IssuerState[policy.Issuers.Count];
        for (var i = 0; i < _issuers.Length; i++)
        {
            var issuer = policy.Issuers[i];
            _issuers[i] = new IssuerState(issuer, documentRetrievers(issuer), settings.ClockSkew, metrics);
        }

        Issuers = Array.AsReadOnly(_issuers);
    }

    /// <summary>In policy file order.</summary>
    public ReadOnlyCollection<IssuerState> Issuers { get; }

    /// <summary>OPS-2 readiness: every issuer has loaded once.</summary>
    public bool AllLoaded => Array.TrueForAll(_issuers, issuer => issuer.IsLoaded);

    public IssuerState Get(string name)
    {
        return Array.Find(_issuers, issuer => string.Equals(issuer.Name, name, StringComparison.Ordinal))
            ?? throw new KeyNotFoundException($"no issuer named '{name}'");
    }

    /// <summary>Exact, ordinal match against the loaded issuers' discovery <c>issuer</c> values (IDN-11).</summary>
    public bool TryFindByDiscoveryIssuer(string issuer, [NotNullWhen(true)] out IssuerState? state) =>
        _byDiscoveryIssuer.TryGetValue(issuer, out state);

    /// <returns>Null when marked loaded; otherwise the IDN-11 conflict, and the issuer stays not loaded.</returns>
    public string? TryMarkLoaded(IssuerState state, string discoveryIssuer)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentException.ThrowIfNullOrEmpty(discoveryIssuer);

        lock (_gate)
        {
            if (state.IsLoaded)
            {
                return null;
            }

            if (_byDiscoveryIssuer.TryGetValue(discoveryIssuer, out var other))
            {
                return $"issuers '{other.Name}' and '{state.Name}' have the same discovery issuer value";
            }

            var updated = new Dictionary<string, IssuerState>(_byDiscoveryIssuer, StringComparer.Ordinal)
            {
                [discoveryIssuer] = state,
            };
            _byDiscoveryIssuer = updated;
            state.MarkLoaded(discoveryIssuer);
            return null;
        }
    }
}
