using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gravenward.Gateway.Telemetry;

internal static class TelemetryServiceCollectionExtensions
{
    /// <summary>
    /// The gateway's metrics (<see cref="GatewayMetrics"/>) on a meter of the host's meter factory. A test can register
    /// its own first.
    /// </summary>
    public static IServiceCollection AddGravenwardMetrics(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddMetrics();
        services.TryAddSingleton(provider =>
            new GatewayMetrics(provider.GetRequiredService<IMeterFactory>().Create(GatewayTelemetry.Name)));
        return services;
    }
}
