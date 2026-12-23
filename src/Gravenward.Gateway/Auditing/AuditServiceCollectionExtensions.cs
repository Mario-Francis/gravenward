using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Health;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway.Auditing;

internal static class AuditServiceCollectionExtensions
{
    /// <summary>
    /// The audit writer for <see cref="GatewaySettings.AuditDirectory"/>, started with the host, and its readiness check
    /// (OPS-2). A test can register its own <see cref="AuditWriter"/> first.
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
        services.AddHostedService<AuditStartup>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IReadinessCheck, AuditReadinessCheck>());
        return services;
    }
}
