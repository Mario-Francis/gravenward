namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// RTE-11: every error the gateway answers itself is <c>{"error":"&lt;reason&gt;","request_id":"&lt;id&gt;"}</c>, with no
/// other detail. Status codes per section 7.4.
/// </summary>
internal static class GatewayError
{
    public static Task WriteAsync(HttpContext context, int statusCode, string reason, string requestId)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(statusCode, StatusCodes.Status400BadRequest);
        ArgumentException.ThrowIfNullOrEmpty(reason);
        ArgumentException.ThrowIfNullOrEmpty(requestId);

        var response = context.Response;
        response.Headers[RequestIdGenerator.HeaderName] = requestId;
        if (statusCode == StatusCodes.Status401Unauthorized)
        {
            // IDN-1
            response.Headers.WWWAuthenticate = "Bearer";
        }

        return JsonBody.WriteAsync(response, statusCode, Body(reason, requestId), context.RequestAborted);
    }

    internal static byte[] Body(string reason, string requestId) => JsonBody.Object(("error", reason), ("request_id", requestId));
}
