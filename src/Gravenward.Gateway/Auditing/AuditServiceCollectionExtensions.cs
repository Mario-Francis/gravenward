using System.Diagnostics.Metrics;
using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Health;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Telemetry;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway.Auditing;

internal static class AuditServiceCollectionExtensions
{
    /// <summary>
    /// The audit writer for <see cref="GatewaySettings.AuditDirectory"/>, started with the host and stopped after the
    /// server with <c>gateway_stop</c> (OPS-3), its readiness check (OPS-2), the pipeline's entries
    /// (<see cref="AuditRecorder"/>), anchoring to <see cref="GatewaySettings.ExportEndpoint"/> (T15), and the audit
    /// metrics (T16). The stop flushes the <see cref="TelemetryExport"/> registered, if any. A test can register its
    /// own <see cref="AuditWriter"/>, <see cref="IDecisionRecorder"/> or <see cref="AnchorService"/> first.
    /// </summary>
    public static IServiceCollection AddGravenwardAudit(this IServiceCollection services, GatewayPolicy policy, GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(settings);

        services.AddLogging();
        services.AddGravenwardMetrics();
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
            Logger = provider.GetRequiredService<ILogger<AuditWriter>>(),
            Metrics = provider.GetRequiredService<GatewayMetrics>(),
        }));
        services.TryAddSingleton<InFlightRequests>();
        services.TryAddSingleton<IDecisionRecorder>(provider => new AuditRecorder(
            provider.GetRequiredService<AuditWriter>(), policy, provider.GetRequiredService<ILogger<AuditRecorder>>()));
        services.TryAddSingleton(provider =>
            new AnchorMetrics(provider.GetRequiredService<IMeterFactory>().Create(AnchorMetrics.MeterName)));
        // Section 8: OTEL_SDK_DISABLED=true turns anchoring off with the rest of the export.
        services.TryAddSingleton(provider => new AnchorService(
            provider.GetRequiredService<AuditWriter>(),
            settings.ExportEndpoint is { } endpoint
                ? AnchorExport.CreateOtlp(endpoint, settings.OtlpProtocol, provider.GetRequiredService<AnchorMetrics>())
                : null,
            settings.AnchorInterval,
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<AnchorService>>(),
            settings.ExportOffCause ?? AnchorService.DefaultOffCause));
        // Before AuditStartup, so that the host stops it after the audit stop: the free disk space is still read while
        // requests drain, and its stop, which never waits for a read (AuditTelemetry), takes nothing from the audit
        // stop's time.
        services.AddHostedService(provider => new AuditTelemetry(
            provider.GetRequiredService<GatewayMetrics>(),
            provider.GetRequiredService<AuditWriter>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<AuditTelemetry>>()));
        services.AddHostedService(provider => new AuditStartup(
            provider.GetRequiredService<AuditWriter>(),
            provider.GetRequiredService<InFlightRequests>(),
            provider.GetRequiredService<ILogger<AuditStartup>>(),
            provider.GetRequiredService<AnchorService>(),
            provider.GetService<TelemetryExport>()));

        // After AuditStartup, so it starts once the writer has been started and stops before the writer's stop begins.
        services.AddHostedService(provider => provider.GetRequiredService<AnchorService>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, AuditReadinessCheck>());
        return services;
    }
}
