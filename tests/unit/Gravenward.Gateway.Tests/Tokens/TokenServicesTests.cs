using Gravenward.Core.Policy;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: IDN-5 one JwtBearer scheme per issuer, sharing the issuer's key cache, and the DI wiring.
public sealed class TokenServicesTests
{
    private const string _policyYaml = """
        version: 1
        issuers:
          - name: entra
            authority: https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0
            audiences: [gateway-api, gateway-client-id]
          - name: keycloak
            authority: http://keycloak.local:8080/realms/county
            audiences: [permits-gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """;

    [Fact]
    public async Task EachIssuerGetsItsOwnSchemeSharingTheKeyCache()
    {
        await using var provider = BuildServices(clockSkewSeconds: 30);
        var registry = provider.GetRequiredService<IssuerRegistry>();
        var options = provider.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>();

        foreach (var issuer in registry.Issuers)
        {
            var scheme = options.Get("issuer:" + issuer.Name);
            var https = issuer.Name == "entra";

            Assert.False(scheme.MapInboundClaims);
            Assert.False(scheme.RefreshOnIssuerKeyNotFound);
            Assert.Equal(https, scheme.RequireHttpsMetadata);
            Assert.Same(issuer.ConfigurationManager, scheme.ConfigurationManager);
            Assert.Equal(issuer.Policy.Authority.AbsoluteUri, scheme.Authority);
            Assert.Equal(TimeSpan.FromSeconds(30), scheme.TokenValidationParameters.ClockSkew);
            Assert.True(scheme.TokenValidationParameters.RequireSignedTokens);
            Assert.True(scheme.TokenValidationParameters.TryAllIssuerSigningKeys);
            Assert.Equal("RS256,RS384,RS512,PS256,ES256,ES384", TokenAssert.Join(scheme.TokenValidationParameters.ValidAlgorithms));
            Assert.Equal(TokenAssert.Join(issuer.Policy.Audiences), TokenAssert.Join(scheme.TokenValidationParameters.ValidAudiences));
        }

        var schemes = provider.GetRequiredService<IAuthenticationSchemeProvider>();
        Assert.NotNull(await schemes.GetSchemeAsync("issuer:entra"));
        Assert.NotNull(await schemes.GetSchemeAsync("issuer:keycloak"));
    }

    [Fact]
    public async Task ValidatorLoaderAndSettingsAreRegistered()
    {
        await using var provider = BuildServices(clockSkewSeconds: 120);

        Assert.NotNull(provider.GetRequiredService<BearerTokenValidator>());
        Assert.True(provider.GetRequiredService<GatewaySettings>().AllowHttpIssuers);
        Assert.Contains(provider.GetServices<IHostedService>(), service => service is IssuerKeyLoader);
        Assert.Equal(
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0/.well-known/openid-configuration",
            provider.GetRequiredService<IssuerRegistry>().Get("entra").MetadataAddress);
    }

    // T18, NFR-5: the Data Protection that AddAuthentication brings in keeps its keys in memory, and no hosted service
    // loads a file-backed key ring at startup, which is what warns on a read-only file system.
    [Fact]
    public async Task DataProtectionKeysStayInMemory()
    {
        await using var provider = BuildServices(clockSkewSeconds: 120);

        Assert.IsType<EphemeralDataProtectionProvider>(provider.GetRequiredService<IDataProtectionProvider>());
        var dataProtection = typeof(EphemeralDataProtectionProvider).Assembly;
        var hostedServices = provider.GetServices<IHostedService>().ToList();
        Assert.DoesNotContain(hostedServices, service => service.GetType().Assembly == dataProtection);
        Assert.Contains(hostedServices, service => service is IssuerKeyLoader);
    }

    // NFR-5: a later AddDataProtection() adds the hosted service back, and the removal that ends
    // GatewayHost.AddGatewayServices takes it out again, whatever the order of the registrations.
    [Fact]
    public async Task DataProtectionHostedServiceAddedBackLaterIsRemovedAgain()
    {
        var services = NewServices();
        services.AddGravenwardTokens(PolicyLoader.Parse(_policyYaml, "test-policy.yaml"), NewSettings(120));
        services.AddDataProtection();
        var dataProtection = typeof(EphemeralDataProtectionProvider).Assembly;
        Assert.Contains(services, descriptor => descriptor.ServiceType == typeof(IHostedService)
            && !descriptor.IsKeyedService
            && descriptor.ImplementationType?.Assembly == dataProtection);

        services.RemoveDataProtectionHostedService();

        await using var provider = services.BuildServiceProvider();
        Assert.IsType<EphemeralDataProtectionProvider>(provider.GetRequiredService<IDataProtectionProvider>());
        var hostedServices = provider.GetServices<IHostedService>().ToList();
        Assert.DoesNotContain(hostedServices, service => service.GetType().Assembly == dataProtection);
        Assert.Contains(hostedServices, service => service is IssuerKeyLoader);
    }

    // T08: with a single scheme the framework would make it the default, and the authentication middleware that
    // WebApplication adds by itself would then run the library's handler on every request.
    [Fact]
    public async Task NoSchemeIsADefaultEvenWithOneIssuer()
    {
        const string oneIssuer = """
            version: 1
            issuers:
              - name: keycloak
                authority: http://keycloak.local:8080/realms/county
                audiences: [permits-gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """;
        await using var provider = BuildServices(clockSkewSeconds: 120, oneIssuer);
        var schemes = provider.GetRequiredService<IAuthenticationSchemeProvider>();

        Assert.NotNull(await schemes.GetSchemeAsync("issuer:keycloak"));
        Assert.Null(await schemes.GetDefaultAuthenticateSchemeAsync());
        Assert.Null(await schemes.GetDefaultChallengeSchemeAsync());
        Assert.Null(await schemes.GetDefaultForbidSchemeAsync());
        Assert.Null(await schemes.GetDefaultSignInSchemeAsync());
        Assert.Null(await schemes.GetDefaultSignOutSchemeAsync());
    }

    private static ServiceProvider BuildServices(int clockSkewSeconds, string policyYaml = _policyYaml)
    {
        var policy = PolicyLoader.Parse(policyYaml, "test-policy.yaml");
        var services = NewServices();
        services.AddGravenwardTokens(policy, NewSettings(clockSkewSeconds));
        return services.BuildServiceProvider();
    }

    private static GatewaySettings NewSettings(int clockSkewSeconds) => new(clockSkewSeconds, allowHttpIssuers: true);

    private static ServiceCollection NewServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddSingleton<IHostApplicationLifetime>(new FakeLifetime());
        return services;
    }
}
