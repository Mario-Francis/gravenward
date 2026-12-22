using System.Text.Json.Nodes;
using Gravenward.Gateway.Tests.Support;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// An in-memory identity provider for an <c>https://idp.example.test/...</c> issuer, so tokens validate with no network,
/// and its signing key.
/// </summary>
internal sealed class TestIdentity : IDisposable
{
    public const string Name = "idp";
    public const string Authority = "https://idp.example.test/realms/test";
    public const string Subject = "user-1";
    public const string Client = "portal-app";

    public TestIdentity()
    {
        Key = TestKey.Rsa("k1");
        Provider = new FakeIdentityProvider(Name, Authority, Key);
    }

    public TestKey Key { get; }

    public FakeIdentityProvider Provider { get; }

    /// <summary>The policy's <c>issuers</c> block.</summary>
    public static string IssuersYaml =>
        $"""
        issuers:
          - name: {Name}
            authority: {Authority}
            audiences: [{TestTokens.Audience}]
        """;

    /// <summary>The default claims: <see cref="Subject"/>, <see cref="Client"/> and every scope the test policies use.</summary>
    public static JsonObject Claims()
    {
        var claims = TestTokens.Claims(Authority, DateTimeOffset.UtcNow);
        claims["azp"] = Client;
        claims["scp"] = "records.read permits.read";
        return claims;
    }

    public string Token(Action<JsonObject>? change = null)
    {
        var claims = Claims();
        change?.Invoke(claims);
        return TestTokens.Sign(Key, claims);
    }

    public void Dispose()
    {
        Key.Dispose();
        GC.SuppressFinalize(this);
    }
}
