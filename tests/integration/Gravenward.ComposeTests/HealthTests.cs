using System.Net;
using Gravenward.ComposeTests.Support;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.ComposeTests;

// T18, TST-2 against the Compose stack. OPS-2: live and ready answer on the health port, 8081, and the same paths
// are no route on the main port, 8080.
public sealed class HealthTests
{
    [Fact]
    public async Task LiveAndReadyAnswerOnTheHealthPort()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Health);

        using var live = await client.GetAsync(new Uri("/healthz/live", UriKind.Relative), cancellationToken);
        using var ready = await client.GetAsync(new Uri("/healthz/ready", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Equal("""{"status":"live"}""", await live.Content.ReadAsStringAsync(cancellationToken));
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("""{"status":"ready"}""", await ready.Content.ReadAsStringAsync(cancellationToken));
    }

    [Theory]
    [InlineData("/healthz/live")]
    [InlineData("/healthz/ready")]
    public async Task HealthPathsAreNoRouteOnTheMainPort(string path)
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);

        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.NotFound, "no_route", cancellationToken);
    }
}
