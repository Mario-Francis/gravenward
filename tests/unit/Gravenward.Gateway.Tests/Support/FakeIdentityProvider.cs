using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Protocols;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>Serves a discovery document and a JWKS from memory, and can be made unreachable. No HTTP.</summary>
internal sealed class FakeIdentityProvider : IDocumentRetriever
{
    private readonly Lock _gate = new();
    private TestKey[] _keys;
    private int _discoveryFetches;
    private int _keyFetches;
    private int _failedFetches;
    private volatile bool _unreachable;

    public FakeIdentityProvider(string name, string authority, params TestKey[] keys)
        : this(name, authority, authority, keys)
    {
    }

    public FakeIdentityProvider(string name, string authority, string discoveryIssuer, params TestKey[] keys)
    {
        Name = name;
        Authority = authority;
        DiscoveryIssuer = discoveryIssuer;
        JwksUri = $"https://keys.example.test/{name}/jwks";
        _keys = keys;
    }

    public string Name { get; }

    public string Authority { get; }

    /// <summary>The <c>issuer</c> value in the discovery document, which tokens must carry as <c>iss</c>.</summary>
    public string DiscoveryIssuer { get; }

    public string JwksUri { get; }

    /// <summary>A YAML flow mapping for the policy's <c>claims</c> block, or null for the IDN-6 defaults.</summary>
    public string? ClaimsYaml { get; init; }

    public bool Unreachable
    {
        get => _unreachable;
        set => _unreachable = value;
    }

    public int DiscoveryFetches => Volatile.Read(ref _discoveryFetches);

    public int KeyFetches => Volatile.Read(ref _keyFetches);

    public int FailedFetches => Volatile.Read(ref _failedFetches);

    public string? LastDiscoveryAddress { get; private set; }

    public void SetKeys(params TestKey[] keys)
    {
        lock (_gate)
        {
            _keys = keys;
        }
    }

    public Task<string> GetDocumentAsync(string address, CancellationToken cancel)
    {
        if (_unreachable)
        {
            Interlocked.Increment(ref _failedFetches);
            throw new IOException("the identity provider is unreachable");
        }

        if (address.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _discoveryFetches);
            LastDiscoveryAddress = address;
            var discovery = new JsonObject { ["issuer"] = DiscoveryIssuer, ["jwks_uri"] = JwksUri };
            return Task.FromResult(discovery.ToJsonString());
        }

        if (string.Equals(address, JwksUri, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _keyFetches);
            var keys = new JsonArray();
            lock (_gate)
            {
                foreach (var key in _keys)
                {
                    keys.Add(key.ToJwk());
                }
            }

            return Task.FromResult(new JsonObject { ["keys"] = keys }.ToJsonString());
        }

        throw new IOException("no document at this address");
    }
}
