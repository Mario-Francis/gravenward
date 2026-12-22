using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.IntegrationTests;

// T08: IDN-7 and the gateway's own token checks. WebApplication adds the authentication middleware by itself, and with
// one issuer the framework would make its scheme the default; the library's JwtBearer handler must still never run.
public sealed class AuthenticationMiddlewareTests
{
    [Fact]
    public async Task LibraryHandlerNeverRunsAndAnInvalidTokenOnAPublicRuleIsAllowed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var identity = new TestIdentity();
        await using var records = await LegacyRecordsServer.StartAsync(cancellationToken);
        var handlerRuns = 0;
        var policy = $$"""
            version: 1
            {{TestIdentity.IssuersYaml}}
            routes:
              - id: records
                match: { path_prefix: /api/records }
                upstream: {{records.Address}}
                protocol: http
                rules:
                  - { id: health, effect: allow, methods: [GET], path: /api/records/health, public: true }
                  - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
            """;
        await using var gateway = await GatewayServer.StartAsync(
            policy,
            identity,
            cancellationToken,
            configureServices: services => services.ConfigureAll<JwtBearerOptions>(options => options.Events = new JwtBearerEvents
            {
                OnMessageReceived = _ =>
                {
                    Interlocked.Increment(ref handlerRuns);
                    return Task.CompletedTask;
                },
            }));
        using var client = gateway.CreateClient();

        using var publicRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/health", UriKind.Relative));
        publicRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "not.a.token");
        using var publicResponse = await client.SendAsync(publicRequest, cancellationToken);
        using var signedIn = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/R-2001", UriKind.Relative));
        signedIn.Headers.Authorization = new AuthenticationHeaderValue("Bearer", identity.Token());
        using var signedInResponse = await client.SendAsync(signedIn, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, publicResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, signedInResponse.StatusCode);
        Assert.Equal(0, Volatile.Read(ref handlerRuns));
    }
}
