using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Health;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tokens;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway;

/// <summary>Builds the web host: Kestrel on the two configured endpoints, health on its own port, the pipeline on the other.</summary>
internal static class GatewayHost
{
    /// <param name="configureServices">Runs before the gateway's own services are added, so a test can replace one.</param>
    public static WebApplication Build(GatewayPolicy policy, GatewaySettings settings, Action<IServiceCollection>? configureServices = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        // No command-line arguments: settings come from environment variables only (OPS-1). A fixed environment name
        // keeps ASP.NET Core's developer exception page out; the pipeline answers its own faults (NFR-2).
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });

        // The framework's request lines include the query string, and the forwarder's include the upstream URL with it.
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Logging.AddFilter("Yarp", LogLevel.Warning);

        // Endpoints set in code take the place of ASPNETCORE_URLS.
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;

            // Each route has its own body limit (RTE-9), which may be above Kestrel's 30 MB default.
            options.Limits.MaxRequestBodySize = null;
            options.Listen(settings.Listen);
            options.Listen(settings.HealthListen);
        });

        configureServices?.Invoke(builder.Services);
        AddGatewayServices(builder.Services, policy, settings);

        var app = builder.Build();
        var health = app.Services.GetRequiredService<HealthEndpoints>();
        var pipeline = app.Services.GetRequiredService<GatewayPipeline>();
        var healthPort = settings.HealthListen.Port;
        RequestDelegate dispatch = context => HealthEndpoints.IsHealthConnection(context.Connection, healthPort)
            ? health.HandleAsync(context)
            : pipeline.HandleAsync(context);
        app.Run(dispatch);
        return app;
    }

    /// <summary>Services a test may have registered already are kept.</summary>
    internal static void AddGatewayServices(IServiceCollection services, GatewayPolicy policy, GatewaySettings settings)
    {
        services.AddSingleton(policy);
        services.AddGravenwardTokens(policy, settings);
        services.AddHttpForwarder();
        services.TryAddSingleton(_ => new DecisionEngine(policy));
        services.TryAddSingleton(_ => new UpstreamClients(policy));
        services.TryAddSingleton<GatewayTransformer>();
        services.TryAddSingleton<IRequestOutcomeSink, NoRequestOutcomes>();
        services.TryAddSingleton<RequestIdGenerator>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, IssuerReadinessCheck>());
        services.TryAddSingleton<HealthEndpoints>();
        services.TryAddSingleton<GatewayPipeline>();
    }
}
