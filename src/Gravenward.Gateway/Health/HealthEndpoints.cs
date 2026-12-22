using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http.Features;

namespace Gravenward.Gateway.Health;

/// <summary>OPS-2 <c>/healthz/live</c> and <c>/healthz/ready</c>, served only on the health port.</summary>
internal sealed class HealthEndpoints
{
    public const string LivePath = "/healthz/live";
    public const string ReadyPath = "/healthz/ready";

    private const string _noRoute = "no_route";

    private static readonly byte[] _live = JsonBody.Object(("status", "live"));
    private static readonly byte[] _ready = JsonBody.Object(("status", "ready"));
    private static readonly byte[] _notReady = JsonBody.Object(("status", "not_ready"));

    private readonly IReadinessCheck[] _checks;
    private readonly RequestIdGenerator _requestIds;

    public HealthEndpoints(IEnumerable<IReadinessCheck> checks, RequestIdGenerator requestIds)
    {
        ArgumentNullException.ThrowIfNull(checks);
        ArgumentNullException.ThrowIfNull(requestIds);
        _checks = [.. checks];
        _requestIds = requestIds;
    }

    /// <summary>Health requests are told apart by the port they arrived on, which a caller cannot fake.</summary>
    public static bool IsHealthConnection(ConnectionInfo connection, int healthPort)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection.LocalPort == healthPort;
    }

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // The host lifts Kestrel's body limit for the routes (RTE-9). Nothing here reads a body, and with a limit of 0
        // Kestrel refuses one and closes the connection instead of draining it after the response.
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } bodySize)
        {
            bodySize.MaxRequestBodySize = 0;
        }

        var path = context.Request.Path.Value;
        var cancellationToken = context.RequestAborted;
        if (string.Equals(path, LivePath, StringComparison.Ordinal))
        {
            await JsonBody.WriteAsync(context.Response, StatusCodes.Status200OK, _live, cancellationToken);
        }
        else if (string.Equals(path, ReadyPath, StringComparison.Ordinal))
        {
            var ready = await IsReadyAsync(cancellationToken);
            await JsonBody.WriteAsync(
                context.Response,
                ready ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable,
                ready ? _ready : _notReady,
                cancellationToken);
        }
        else
        {
            await GatewayError.WriteAsync(context, StatusCodes.Status404NotFound, _noRoute, _requestIds.Next());
        }
    }

    public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
    {
        foreach (var check in _checks)
        {
            try
            {
                if (!await check.IsReadyAsync(cancellationToken))
                {
                    return false;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return false;
            }
        }

        return true;
    }
}
