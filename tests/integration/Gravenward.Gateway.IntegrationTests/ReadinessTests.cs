using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Gravenward.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.IntegrationTests;

// T08, deferred from T07: OPS-2 and OPS-6 through the real host. Not ready until the issuer has loaded once, then ready,
// and still ready after a later refresh fails.
public sealed class ReadinessTests
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task ReadyOnceTheIssuerHasLoadedAndStillReadyAfterARefreshFails()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var identity = new TestIdentity();
        identity.Provider.Unreachable = true;
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        var policy = $$"""
            version: 1
            {{TestIdentity.IssuersYaml}}
            routes:
              - id: records
                match: { path_prefix: /api/records }
                upstream: {{records.Address}}
                protocol: http
                rules:
                  - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
            """;
        await using var gateway = await GatewayServer.StartAsync(policy, identity, cancellationToken, waitUntilReady: false);
        using var health = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = gateway.HealthAddress };
        using var client = gateway.CreateClient();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, await ReadyAsync(health));

        identity.Provider.Unreachable = false;
        Assert.True(await WaitAsync(async () => await ReadyAsync(health) == HttpStatusCode.OK), "never became ready");
        using (var first = Get(identity.Token()))
        {
            using var response = await client.SendAsync(first, cancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // A key ID the cache does not have makes the gateway refresh its keys, which now fails.
        identity.Provider.Unreachable = true;
        using var unknownKey = TestKey.Rsa("rotated");
        using (var unknown = Get(TestTokens.Sign(unknownKey, TestIdentity.Claims())))
        {
            using var response = await client.SendAsync(unknown, cancellationToken);
            await GatewayErrors.AssertAsync(response, HttpStatusCode.Unauthorized, "invalid_token", cancellationToken);
        }

        var issuer = gateway.Services.GetRequiredService<IssuerRegistry>().Get(TestIdentity.Name);
        Assert.True(await WaitAsync(() => Task.FromResult(issuer.RefreshFailures > 0)), "the refresh did not fail");
        Assert.Equal(HttpStatusCode.OK, await ReadyAsync(health));

        // The cached keys stay in use.
        using var again = Get(identity.Token());
        using var againResponse = await client.SendAsync(again, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, againResponse.StatusCode);
    }

    private static HttpRequestMessage Get(string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/R-2001", UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static async Task<HttpStatusCode> ReadyAsync(HttpClient health)
    {
        using var response = await health.GetAsync(new Uri("/healthz/ready", UriKind.Relative), TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<bool> WaitAsync(Func<Task<bool>> condition)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (await condition())
            {
                return true;
            }

            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        return false;
    }
}
