using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Http;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-8 and RTE-17. Slow headers give 504; a body that stalls after the headers closes the caller's connection. T13
// (deferred from T08): the completion entry records upstream_timeout in both cases. The records route's 3 s leaves room
// on both sides on a slow machine: a 100 ms answer is in time, and a 6 s one is cut off well before it comes. The stalling
// route's is 2 s, as that test waits for all of it.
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
                timeout_seconds: 3
                rules:
                  - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
              - id: stalling
                match: { path_prefix: /stall }
                upstream: {{_stalling.Address}}
                protocol: http
                timeout_seconds: 2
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
        using var request = Get("/api/records/slow?delay_ms=6000");
        var stopwatch = Stopwatch.StartNew();

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.GatewayTimeout, "upstream_timeout", cancellationToken);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromMilliseconds(5500), "the gateway waited for the slow response");
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("upstream_timeout", outcome.Reason);
        Assert.Null(outcome.UpstreamStatus);
        var completion = AuditLog.Completion(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken));
        Assert.Equal("upstream_timeout", Text(completion, "reason"));
        Assert.False(completion.ContainsKey("upstream_status"));
    }

    // The same route answers in time. The first request also opens the connection to the older system, so it is not
    // the one measured against the timeout.
    [Fact]
    public async Task FastEnoughIsForwarded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var warmUp = Get("/api/records/slow?delay_ms=0");
        using var warmUpResponse = await client.SendAsync(warmUp, cancellationToken);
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

        // RTE-17: the caller only sees the connection close; the completion entry says why.
        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken);
        Assert.Equal("allow", Text(AuditLog.Decision(entries), "decision"));
        var completion = AuditLog.Completion(entries);
        Assert.Equal("upstream_timeout", Text(completion, "reason"));
        Assert.Equal(200, Number(completion, "upstream_status"));
        Assert.Equal("stalling", Text(completion, "route_id"));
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
