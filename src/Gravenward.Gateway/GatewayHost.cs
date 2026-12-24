using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Health;
using Gravenward.Gateway.Logging;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tokens;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway;

/// <summary>Builds the web host: Kestrel on the two configured endpoints, health on its own port, the pipeline on the other.</summary>
internal static class GatewayHost
{
    /// <summary>
    /// OPS-3: the web server's time for connections at a stop. Requests in flight get 30 s, after which the audit stop
    /// aborts them (<see cref="AuditStartup"/>); the server closes any connection still open a little later.
    /// </summary>
    public static readonly TimeSpan ShutdownTimeout = AuditStartup.DefaultDrainTimeout + AuditStartup.DefaultAbortGrace;

    /// <param name="configureServices">Runs before the gateway's own services are added, so a test can replace one.</param>
    public static WebApplication Build(GatewayPolicy policy, GatewaySettings settings, Action<IServiceCollection>? configureServices = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        // A fixed environment name keeps ASP.NET Core's developer exception page out; the pipeline answers its own faults
        // (NFR-2). Both it and the content root are set here so that no ASPNETCORE_ or DOTNET_ variable can choose them.
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            EnvironmentName = Environments.Production,
        });

        // OPS-1: gateway settings come from GatewaySettings only. The builder has already loaded appsettings files and
        // every environment variable into its configuration, where Kestrel would add endpoints from Kestrel__Endpoints__*,
        // logging would take levels from Logging__* and the forwarded headers filter could be switched on.
        builder.Configuration.Sources.Clear();

        // TEL-1 to TEL-4: the exporting providers, built now so that the first request is traced, or none when export
        // is off. TEL-3: JSON lines on the console, and the same records over OTLP when export is on. A test's own
        // logger providers, added by configureServices below, are kept.
        var telemetry = TelemetryExport.Create(settings);
        builder.Services.AddSingleton(_ => telemetry);
        GatewayLogging.Configure(builder.Logging, telemetry);

        // OPS-3: requests in flight at SIGTERM get up to 30 s, counted by the audit stop, which then aborts those still
        // running and records them as shutdown_aborted. The server stops first and closes what is left of its
        // connections once this time is up; the audit writer's stop after it has its own limits (AuditStartup).
        builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = ShutdownTimeout);

        // The only endpoints: with the configuration empty there are no URLs or Kestrel endpoints from anywhere else.
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;

            // Each route has its own body limit (RTE-9), which may be above Kestrel's 30 MB default. The header limits stay
            // at Kestrel's defaults: their 32 KB in total is what bounds a decision entry's size (section 7.7).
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
        services.AddLogging();
        services.AddGravenwardMetrics();
        services.TryAddSingleton(_ => TelemetryExport.Create(settings));
        services.AddGravenwardTokens(policy, settings);
        services.AddHttpForwarder();
        services.TryAddSingleton(_ => new DecisionEngine(policy));
        services.TryAddSingleton(provider =>
            new UpstreamClients(policy, provider.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton<GatewayTransformer>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestOutcomeSink, TelemetryOutcomeSink>());
        services.TryAddSingleton<RequestIdGenerator>();
        services.TryAddSingleton<InFlightRequests>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, IssuerReadinessCheck>());

        // The policy is already loaded, so gateway_start and every decision entry can record its hash (AUD-5, 7.2).
        services.AddGravenwardAudit(policy, settings);
        services.TryAddSingleton<HealthEndpoints>();
        services.TryAddSingleton<GatewayPipeline>();

        // NFR-5: last, so that no registration above or before this one has brought it back.
        services.RemoveDataProtectionHostedService();
    }
}
