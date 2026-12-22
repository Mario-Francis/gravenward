using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-8 and RTE-17 with timeout_seconds: 1. Slow headers give 504; a body that stalls after the headers closes the
// caller's connection. The completion entry itself comes in T13; here the outcome it is written from is checked.
public sealed class UpstreamTimeoutTests : IAsyncLifetime
{
    private readonly TestIdentity _identity = new();
    private LegacyRecordsServer? _records;
    private TestUpstream? _stalling;
    private GatewayServer? _gateway;

    private GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _stalling = await TestUpstream.StartAsync(StallAfterHeadersAsync, cancellationToken);
        var policy = $$"""
            version: 1
            {{TestIdentity.IssuersYaml}}
            routes:
              - id: records
                match: { path_prefix: /api/records }
                upstream: {{_records.Address}}
                protocol: http
                timeout_seconds: 1
                rules:
                  - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
              - id: stalling
                match: { path_prefix: /stall }
                upstream: {{_stalling.Address}}
                protocol: http
                timeout_seconds: 1
                rules:
                  - { id: stall-read, effect: allow, path: /stall/**, require: { scopes: [records.read] } }
            """;
        _gateway = await GatewayServer.StartAsync(policy, _identity, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync();
        }

        if (_stalling is not null)
        {
            await _stalling.DisposeAsync();
        }

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _identity.Dispose();
        GC.SuppressFinalize(this);
    }

    // RTE-8, RTE-17 first half
    [Fact]
    public async Task SlowHeadersGive504()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Get("/api/records/slow?delay_ms=3000");
        var stopwatch = Stopwatch.StartNew();

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.GatewayTimeout, "upstream_timeout", cancellationToken);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromMilliseconds(2900), "the gateway waited for the slow response");
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("upstream_timeout", outcome.Reason);
        Assert.Null(outcome.UpstreamStatus);
    }

    // The same route answers in time.
    [Fact]
    public async Task FastEnoughIsForwarded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Get("/api/records/slow?delay_ms=100");

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // RTE-17 second half
    [Fact]
    public async Task StalledBodyClosesTheConnection()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Get("/stall/x");

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));

        var failure = await Record.ExceptionAsync(() => response.Content.ReadAsStringAsync(cancellationToken));

        Assert.True(failure is HttpRequestException or IOException, $"expected the connection to close, got {failure}");
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("upstream_timeout", outcome.Reason);
        Assert.Equal(200, outcome.UpstreamStatus);
    }

    private static async Task StallAfterHeadersAsync(HttpContext context)
    {
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync("partial", context.RequestAborted);
        await context.Response.Body.FlushAsync(context.RequestAborted);
        try
        {
            await Task.Delay(Timeout.Infinite, context.RequestAborted);
        }
        catch (OperationCanceledException)
        {
            // The gateway gave up on this request.
        }
    }

    private HttpRequestMessage Get(string path)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _identity.Token());
        return request;
    }
}
