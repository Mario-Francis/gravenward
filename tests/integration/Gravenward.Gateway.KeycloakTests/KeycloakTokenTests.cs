using System.Diagnostics.Metrics;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Gravenward.Gateway.KeycloakTests;

// T07: real Keycloak tokens through BearerTokenValidator, with discovery and keys fetched over http (IDN-6, IDN-10, IDN-12).
// Assertion messages never hold token text (IDN-8).
public sealed class KeycloakTokenTests(KeycloakFixture keycloak) : IClassFixture<KeycloakFixture>, IAsyncLifetime
{
    private const string _issuerName = "keycloak";

    private readonly Meter _meter = new(IssuerKeyMetrics.MeterName);
    private BearerTokenValidator? _validator;

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var policy = PolicyLoader.Parse(PolicyYaml(keycloak.Authority), "test.yaml");
        var settings = new GatewaySettings(GatewaySettings.DefaultClockSkewSeconds, allowHttpIssuers: true);
        Assert.Null(IssuerSecurity.Check(policy, settings));

        var registry = new IssuerRegistry(policy, settings, IssuerDocumentRetrievers.Http, new IssuerKeyMetrics(_meter));
        var issuer = registry.Get(_issuerName);
        var configuration = await issuer.ConfigurationManager.GetConfigurationAsync(cancellationToken);
        Assert.Equal(keycloak.Authority.AbsoluteUri, configuration.Issuer);
        Assert.Null(registry.TryMarkLoaded(issuer, configuration.Issuer));

        _validator = new BearerTokenValidator(registry, settings, TimeProvider.System);
    }

    public ValueTask DisposeAsync()
    {
        _meter.Dispose();
        GC.SuppressFinalize(this);
        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task ClientCredentialsTokenMaps()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await keycloak.GetClientTokenAsync(KeycloakFixture.SyncClientId, KeycloakFixture.SyncClientSecret, cancellationToken);
        var jwt = new JsonWebToken(token);

        var check = await ValidateAsync(token);

        AssertAccepted(check);
        Assert.Equal(KeycloakFixture.SyncClientId, PayloadString(jwt, "azp"));
        Assert.Equal(KeycloakFixture.SyncClientId, check.Client);
        Assert.NotNull(check.Subject);
        Assert.Equal(PayloadString(jwt, "sub"), check.Subject);
        Assert.Equal(SplitScopes(PayloadString(jwt, "scope")), string.Join(",", check.Scopes));
    }

    [Fact]
    public async Task UserTokenMaps()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await keycloak.GetUserTokenAsync(cancellationToken);
        var jwt = new JsonWebToken(token);

        var check = await ValidateAsync(token);

        AssertAccepted(check);
        Assert.NotNull(check.Subject);
        Assert.Equal(PayloadString(jwt, "sub"), check.Subject);
        Assert.Equal(KeycloakFixture.PortalClientId, PayloadString(jwt, "azp"));
        Assert.Equal(KeycloakFixture.PortalClientId, check.Client);
        Assert.Contains(KeycloakFixture.UserRole, check.Roles);

        // Keycloak puts scopes in a space-separated scope claim; the requested openid scope is always in it.
        Assert.Equal(SplitScopes(PayloadString(jwt, "scope")), string.Join(",", check.Scopes));
        Assert.Contains("openid", check.Scopes);
    }

    [Fact]
    public async Task TamperedSignatureGivesInvalidToken()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await keycloak.GetUserTokenAsync(cancellationToken);
        AssertAccepted(await ValidateAsync(token));

        var check = await ValidateAsync(TamperSignature(token));

        AssertRejected(TokenReasons.InvalidToken, check);
        Assert.Equal(_issuerName, check.IssuerName);
    }

    [Fact]
    public async Task TokenWithoutTheGatewayAudienceGivesWrongAudience()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await keycloak.GetClientTokenAsync(KeycloakFixture.ToolClientId, KeycloakFixture.ToolClientSecret, cancellationToken);
        Assert.DoesNotContain(KeycloakFixture.GatewayAudience, new JsonWebToken(token).Audiences);

        var check = await ValidateAsync(token);

        AssertRejected(TokenReasons.WrongAudience, check);
        Assert.Equal(_issuerName, check.IssuerName);
    }

    private Task<TokenCheck> ValidateAsync(string token)
    {
        var validator = _validator ?? throw new InvalidOperationException("the validator is not set up");
        var headers = new HeaderDictionary { ["Authorization"] = "Bearer " + token };
        return validator.ValidateAsync(headers, TestContext.Current.CancellationToken);
    }

    private static void AssertAccepted(TokenCheck check)
    {
        Assert.True(check.Succeeded, $"rejected with {check.Reason}");
        Assert.Equal(StatusCodes.Status200OK, check.StatusCode);
        Assert.Equal(_issuerName, check.IssuerName);
    }

    private static void AssertRejected(string reason, TokenCheck check)
    {
        Assert.False(check.Succeeded);
        Assert.Equal(reason, check.Reason);
        Assert.Equal(StatusCodes.Status401Unauthorized, check.StatusCode);
    }

    private static string? PayloadString(JsonWebToken jwt, string claim) =>
        jwt.TryGetPayloadValue<string>(claim, out var value) ? value : null;

    private static string SplitScopes(string? scope) =>
        string.Join(",", (scope ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));

    private static string TamperSignature(string token)
    {
        var signatureStart = token.LastIndexOf('.') + 1;
        var chars = token.ToCharArray();

        // Well inside the signature: the last base64url character carries unused bits, so changing it may not change the
        // decoded signature.
        var index = signatureStart + 10;
        chars[index] = chars[index] == 'A' ? 'B' : 'A';
        return new string(chars);
    }

    private static string PolicyYaml(Uri authority) => $$"""
        version: 1
        issuers:
          - name: {{_issuerName}}
            authority: {{authority.AbsoluteUri}}
            audiences: [{{KeycloakFixture.GatewayAudience}}]
        routes:
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://legacy-permits:8080
            protocol: http
            rules:
              - id: portal
                effect: allow
                methods: [POST]
                require: { roles: [{{KeycloakFixture.UserRole}}] }
        """;
}
