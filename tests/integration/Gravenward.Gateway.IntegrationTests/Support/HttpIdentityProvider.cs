using System.Text.Json.Nodes;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// An identity provider over plain HTTP on loopback, for a gateway run as its own process, which cannot be given an
/// in-memory one (IDN-12). It serves a discovery document whose issuer is <see cref="Authority"/> and a JWKS with one
/// signing key.
/// </summary>
internal sealed class HttpIdentityProvider : IAsyncDisposable
{
    public const string Name = "local";
    private const string _realm = "/realms/test";

    private readonly TestUpstream _server;

    private HttpIdentityProvider(TestUpstream server, TestKey key)
    {
        _server = server;
        Key = key;
        Authority = new Uri(server.Address, _realm).ToString();
    }

    /// <summary>An <c>http://</c> authority, such as <c>http://127.0.0.1:41234/realms/test</c>.</summary>
    public string Authority { get; }

    public TestKey Key { get; }

    /// <summary>The policy's <c>issuers</c> block.</summary>
    public string IssuersYaml =>
        $"""
        issuers:
          - name: {Name}
            authority: {Authority}
            audiences: [{TestTokens.Audience}]
        """;

    public static async Task<HttpIdentityProvider> StartAsync(CancellationToken cancellationToken)
    {
        var key = TestKey.Rsa("http-k1");
        try
        {
            var server = await TestUpstream.StartAsync(context => ServeAsync(context, key), cancellationToken);
            return new HttpIdentityProvider(server, key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>A token from this issuer with the default test claims and the <c>records.read</c> scope.</summary>
    public string Token()
    {
        var claims = TestTokens.Claims(Authority, DateTimeOffset.UtcNow);
        claims["scp"] = "records.read";
        return TestTokens.Sign(Key, claims);
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _server.DisposeAsync();
        Key.Dispose();
    }

    private static Task ServeAsync(HttpContext context, TestKey key)
    {
        var authority = $"http://{context.Request.Host}{_realm}";
        JsonObject? document = context.Request.Path.Value switch
        {
            _realm + "/.well-known/openid-configuration" => new JsonObject { ["issuer"] = authority, ["jwks_uri"] = authority + "/jwks" },
            _realm + "/jwks" => new JsonObject { ["keys"] = new JsonArray(key.ToJwk()) },
            _ => null,
        };

        if (document is null)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }

        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync(document.ToJsonString(), context.RequestAborted);
    }
}
