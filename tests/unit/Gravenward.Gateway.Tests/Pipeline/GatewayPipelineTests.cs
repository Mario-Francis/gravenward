using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-10 the gateway makes its own request ID; RTE-2 until routing exists, every main-port request is no_route.
public sealed class GatewayPipelineTests
{
    [Fact]
    public async Task CallerRequestIdIsIgnored()
    {
        var pipeline = new GatewayPipeline(new RequestIdGenerator(new FakeTime()));
        var context = new DefaultHttpContext();
        context.Request.Headers["X-Request-Id"] = "caller-chosen-id";
        context.Response.Body = new MemoryStream();

        await pipeline.HandleAsync(context);

        var requestId = context.Response.Headers["X-Request-Id"].ToString();
        Assert.NotEqual("caller-chosen-id", requestId);
        Assert.Matches(@"\A[0-9A-HJKMNP-TV-Z]{26}\z", requestId);
        Assert.Equal(404, context.Response.StatusCode);
    }
}
