using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Health;
using Gravenward.Gateway.Pipeline;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway.Auditing;

internal static class AuditServiceCollectionExtensions
{
    /// <summary>
    /// The audit writer for <see cref="GatewaySettings.AuditDirectory"/>, started with the host and stopped after the
    /// server with <c>gateway_stop</c> (OPS-3), its readiness check (OPS-2), the pipeline's entries
    /// (<see cref="AuditRecorder"/>), and anchoring to <see cref="GatewaySettings.OtlpEndpoint"/> (T15). A test can
    /// register its own <see cref="AuditWriter"/>, <see cref="IDecisionRecorder"/> or <see cref="AnchorService"/>
    /// first.
    /// </summary>
    public static IServiceCollection AddGravenwardAudit(this IServiceCollection services, GatewayPolicy policy, GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider => new AuditWriter(new AuditWriterOptions
        {
            Folder = settings.AuditDirectory,
            GatewayStart = new AuditGatewayStart(
                BuildInfo.Version,
                BuildInfo.Commit,
                BuildInfo.BuildDate,
                policy.Sha256,
                settings.AllowHttpIssuers),
            RotateMegabytes = settings.AuditRotateMegabytes,
            TimeProvider = provider.GetRequiredService<TimeProvider>(),
            Log = Console.Error,
        }));
        services.TryAddSingleton<InFlightRequests>();
        services.TryAddSingleton<IDecisionRecorder>(provider =>
            new AuditRecorder(provider.GetRequiredService<AuditWriter>(), policy, Console.Error));
        services.TryAddSingleton(provider =>
            new AnchorMetrics(provider.GetRequiredService<IMeterFactory>().Create(AnchorMetrics.MeterName)));
        services.TryAddSingleton(provider => new AnchorService(
            provider.GetRequiredService<AuditWriter>(),
            settings.OtlpEndpoint is { } endpoint
                ? AnchorExport.CreateOtlp(endpoint, settings.OtlpProtocol, provider.GetRequiredService<AnchorMetrics>())
                : null,
            settings.AnchorInterval,
            provider.GetRequiredService<TimeProvider>(),
            Console.Error));
        services.AddHostedService(provider => new AuditStartup(
            provider.GetRequiredService<AuditWriter>(),
            provider.GetRequiredService<InFlightRequests>(),
            Console.Error,
            provider.GetRequiredService<AnchorService>()));

        // After AuditStartup, so it starts once the writer has been started and stops before the writer's stop begins.
        services.AddHostedService(provider => provider.GetRequiredService<AnchorService>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, AuditReadinessCheck>());
        return services;
    }
}
