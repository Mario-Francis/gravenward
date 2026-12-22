using System.Net;
using Gravenward.Gateway.IntegrationTests.Support;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-10 on forwarded responses. The older system's own X-Request-Id is replaced by the gateway's; the rest of its
// response passes unchanged.
public sealed class ResponseHeaderTests
{
    [Fact]
    public async Task UpstreamRequestIdIsOverwritten()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var upstream = await TestUpstream.StartAsync(
            context =>
            {
                context.Response.Headers["X-Request-Id"] = "upstream-chosen";
                context.Response.Headers["X-Legacy"] = "kept";
                context.Response.StatusCode = StatusCodes.Status201Created;
                return context.Response.WriteAsync("created", context.RequestAborted);
            },
            cancellationToken);
        var policy = $$"""
            version: 1
            routes:
              - id: legacy
                match: { path_prefix: /legacy }
                upstream: {{upstream.Address}}
                protocol: http
                rules:
                  - { id: open, effect: allow, path: /legacy/**, public: true }
            """;
        await using var gateway = await GatewayServer.StartAsync(policy, identity: null, cancellationToken);
        using var client = gateway.CreateClient();

        using var response = await client.GetAsync(new Uri("/legacy/item", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("created", await response.Content.ReadAsStringAsync(cancellationToken));
        Assert.Equal("kept", Assert.Single(response.Headers.GetValues("X-Legacy")));
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.Matches(GatewayErrors.Ulid(), requestId);
        var outcome = await gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("allowed", outcome.Reason);
        Assert.Equal(201, outcome.UpstreamStatus);
    }
}
