namespace Gravenward.Gateway.Pipeline;

/// <summary>Requests on the main port. For now every request is <c>no_route</c>; routing and forwarding come next.</summary>
internal sealed class GatewayPipeline
{
    private const string _noRoute = "no_route";

    private readonly RequestIdGenerator _requestIds;

    public GatewayPipeline(RequestIdGenerator requestIds)
    {
        ArgumentNullException.ThrowIfNull(requestIds);
        _requestIds = requestIds;
    }

    public Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // RTE-10: an X-Request-Id sent by the caller is never read.
        var requestId = _requestIds.Next();
        return GatewayError.WriteAsync(context, StatusCodes.Status404NotFound, _noRoute, requestId);
    }
}
