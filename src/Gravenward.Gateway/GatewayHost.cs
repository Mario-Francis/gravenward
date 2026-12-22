using Gravenward.Core.Policy;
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

        // No command-line arguments: settings come from environment variables only (OPS-1).
        var builder = WebApplication.CreateSlimBuilder();

        // Endpoints set in code take the place of ASPNETCORE_URLS.
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(settings.Listen);
            options.Listen(settings.HealthListen);
        });

        configureServices?.Invoke(builder.Services);
        builder.Services.AddSingleton(policy);
        builder.Services.AddGravenwardTokens(policy, settings);
        builder.Services.TryAddSingleton<RequestIdGenerator>();
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, IssuerReadinessCheck>());
        builder.Services.TryAddSingleton<HealthEndpoints>();
        builder.Services.TryAddSingleton<GatewayPipeline>();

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
}
