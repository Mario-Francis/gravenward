using System.Text;
using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-11 one error shape; IDN-1 WWW-Authenticate on 401.
public sealed class GatewayErrorTests
{
    private const string _requestId = "01JFZ8Q6Y3S5V7X9A1C3E5G7J9";

    [Theory]
    [InlineData(400, "path_rejected")]
    [InlineData(401, "missing_token")]
    [InlineData(401, "invalid_token")]
    [InlineData(403, "no_matching_rule")]
    [InlineData(404, "no_route")]
    [InlineData(413, "body_too_large")]
    [InlineData(502, "upstream_error")]
    [InlineData(503, "issuer_unavailable")]
    [InlineData(503, "internal_error")]
    [InlineData(504, "upstream_timeout")]
    public async Task BodyIsExactlyTheReasonAndTheRequestId(int status, string reason)
    {
        var context = NewContext();

        await GatewayError.WriteAsync(context, status, reason, _requestId);

        Assert.Equal(status, context.Response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", context.Response.ContentType);
        Assert.Equal($$"""{"error":"{{reason}}","request_id":"{{_requestId}}"}""", Body(context));
        Assert.Equal<long?>(Encoding.UTF8.GetByteCount(Body(context)), context.Response.ContentLength);
        Assert.Equal(_requestId, context.Response.Headers["X-Request-Id"].ToString());
    }

    [Fact]
    public async Task UnauthorizedAsksForABearerToken()
    {
        var context = NewContext();

        await GatewayError.WriteAsync(context, 401, "missing_token", _requestId);

        Assert.Equal("Bearer", context.Response.Headers.WWWAuthenticate.ToString());
    }

    [Theory]
    [InlineData(400, "invalid_host")]
    [InlineData(403, "explicit_deny")]
    [InlineData(404, "no_route")]
    [InlineData(503, "issuer_unavailable")]
    public async Task OtherErrorsDoNotAskForAToken(int status, string reason)
    {
        var context = NewContext();

        await GatewayError.WriteAsync(context, status, reason, _requestId);

        Assert.False(context.Response.Headers.ContainsKey("WWW-Authenticate"));
    }

    [Fact]
    public async Task SuccessStatusIsRefused()
    {
        var context = NewContext();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => GatewayError.WriteAsync(context, 200, "allowed", _requestId));
    }

    private static DefaultHttpContext NewContext()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static string Body(DefaultHttpContext context) =>
        Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
}
