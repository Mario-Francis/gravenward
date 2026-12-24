using System.Diagnostics.Metrics;
using Gravenward.Core.Policy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway.Tokens;

internal static class TokenServiceCollectionExtensions
{
    /// <summary>
    /// Registers one JwtBearer scheme per issuer (IDN-5), none of them a default, the issuer registry, the startup key
    /// loader (OPS-6) and the validator. A test can register its own <see cref="IssuerDocumentRetrieverFactory"/> or <see cref="TimeProvider"/> first.
    /// </summary>
    public static IServiceCollection AddGravenwardTokens(this IServiceCollection services, GatewayPolicy policy, GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        services.AddLogging();
        services.AddMetrics();
        services.TryAddSingleton(settings);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(IssuerDocumentRetrievers.Http);
        services.TryAddSingleton(provider =>
            new IssuerKeyMetrics(provider.GetRequiredService<IMeterFactory>().Create(IssuerKeyMetrics.MeterName)));
        services.TryAddSingleton(provider => new IssuerRegistry(
            policy,
            settings,
            provider.GetRequiredService<IssuerDocumentRetrieverFactory>(),
            provider.GetRequiredService<IssuerKeyMetrics>()));
        services.TryAddSingleton(provider => new BearerTokenValidator(
            provider.GetRequiredService<IssuerRegistry>(),
            settings,
            provider.GetRequiredService<TimeProvider>()));
        services.AddHostedService(provider => new IssuerKeyLoader(
            provider.GetRequiredService<IssuerRegistry>(),
            provider.GetRequiredService<IHostApplicationLifetime>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<IssuerKeyLoader>>()));

        var authentication = services.AddAuthentication();
        services.Replace(ServiceDescriptor.Singleton<IAuthenticationSchemeProvider, NoDefaultSchemeProvider>());
        KeepDataProtectionInMemory(services);
        foreach (var issuer in policy.Issuers)
        {
            var name = issuer.Name;
            authentication.AddJwtBearer(IssuerState.SchemePrefix + name);
            services.AddOptions<JwtBearerOptions>(IssuerState.SchemePrefix + name)
                .Configure<IssuerRegistry>((options, registry) => ConfigureScheme(options, registry.Get(name)));
        }

        return services;
    }

    /// <summary>
    /// Removes the hosted service of ASP.NET Data Protection (see <see cref="KeepDataProtectionInMemory"/>). Any later
    /// <c>AddDataProtection()</c> adds it back, so <see cref="GatewayHost.AddGatewayServices"/> runs this again last.
    /// </summary>
    public static void RemoveDataProtectionHostedService(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        var dataProtectionAssembly = typeof(EphemeralDataProtectionProvider).Assembly;
        for (var index = services.Count - 1; index >= 0; index--)
        {
            var descriptor = services[index];
            if (descriptor.ServiceType == typeof(IHostedService)
                && !descriptor.IsKeyedService
                && descriptor.ImplementationType?.Assembly == dataProtectionAssembly)
            {
                services.RemoveAt(index);
            }
        }
    }

    /// <summary>
    /// NFR-5: AddAuthentication brings in ASP.NET Data Protection, which the gateway never uses (it issues no cookies
    /// or protected data). Its keys stay in memory, so nothing is written to disk, and its hosted service, which only
    /// loads the file-backed key ring at startup, is removed: that load is what warns on a read-only or container file
    /// system, even with the ephemeral provider in place.
    /// </summary>
    private static void KeepDataProtectionInMemory(IServiceCollection services)
    {
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        services.RemoveDataProtectionHostedService();
    }

    // The scheme shares the issuer's key cache and parameters, so both see the same keys and refreshes.
    private static void ConfigureScheme(JwtBearerOptions options, IssuerState issuer)
    {
        var https = IssuerSecurity.UsesHttps(issuer.Policy);
        options.Authority = issuer.Policy.Authority.AbsoluteUri;
        options.MapInboundClaims = false;
        options.RequireHttpsMetadata = https;
        // The validator owns refreshing (IssuerState.RefreshAsync), so the rate limit it mirrors stays in step.
        options.RefreshOnIssuerKeyNotFound = false;
        options.ConfigurationManager = issuer.ConfigurationManager;
        options.TokenValidationParameters = issuer.ValidationParameters.Clone();
    }
}
