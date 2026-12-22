using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-9 and RTE-18 with max_body_mb: 1. The completion entry itself comes in T13; here the outcome it is written
// from is checked.
public sealed class BodyLimitTests : IAsyncLifetime
{
    private const int _limit = 1024 * 1024;

    private readonly TestIdentity _identity = new();
    private readonly TaskCompletionSource _earlyResponseSent = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TestCertificateFiles? _certificates;
    private LegacyRecordsServer? _records;
    private TestUpstream? _counting;
    private TestUpstream? _earlyResponder;
    private GatewayServer? _gateway;

    private GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    private TestUpstream Counting => _counting ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _certificates = TestCertificateFiles.CreateForLocalhost();
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _counting = await TestUpstream.StartAsync(context => context.Response.WriteAsync("reached", context.RequestAborted), cancellationToken);

        // Over HTTPS the gateway talks HTTP/2 to it, so its response can start while the request body is still coming.
        _earlyResponder = await TestUpstream.StartAsync(RespondBeforeReadingTheBodyAsync, cancellationToken, _certificates.ServerCertificate);
        var policy = $$"""
            version: 1
            {{TestIdentity.IssuersYaml}}
            routes:
              - id: records
                match: { path_prefix: /api/records }
                upstream: {{_records.Address}}
                protocol: http
                max_body_mb: 1
                rules:
                  - { id: records-write, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
              - id: counting
                match: { path_prefix: /counting }
                upstream: {{_counting.Address}}
                protocol: http
                max_body_mb: 1
                rules:
                  - { id: counting-write, effect: allow, path: /counting/**, require: { scopes: [records.read] } }
              - id: early
                match: { path_prefix: /early }
                upstream: {{_earlyResponder.Address}}
                upstream_ca_file: {{_certificates.AuthorityPath}}
                protocol: http
                max_body_mb: 1
                rules:
                  - { id: early-write, effect: allow, path: /early/**, require: { scopes: [records.read] } }
            """;
        _gateway = await GatewayServer.StartAsync(policy, _identity, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync();
        }

        if (_earlyResponder is not null)
        {
            await _earlyResponder.DisposeAsync();
        }

        if (_counting is not null)
        {
            await _counting.DisposeAsync();
        }

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _certificates?.Dispose();
        _identity.Dispose();
        GC.SuppressFinalize(this);
    }

    // RTE-9: refused from the Content-Length alone; the older system sees nothing.
    [Fact]
    public async Task ContentLengthOverTheLimitIs413BeforeForwarding()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Post("/counting/upload", new ByteArrayContent(new byte[_limit + 1]));

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.RequestEntityTooLarge, "body_too_large", cancellationToken);
        Assert.Equal(0, Counting.Requests);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);
    }

    // RTE-9: exactly the limit is fine.
    [Fact]
    public async Task BodyAtTheLimitIsForwarded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Post("/api/records/echo/upload", new StreamContent(new UnknownLengthStream(new byte[_limit])));

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal(_limit, echo.BodyLength);
    }

    // RTE-9, RTE-18: a chunked body passes the limit while it is forwarded, before any response has started.
    [Fact]
    public async Task ChunkedBodyOverTheLimitIs413()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Post("/api/records/echo/upload", new StreamContent(new UnknownLengthStream(new byte[_limit + (64 * 1024)])));

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.RequestEntityTooLarge, "body_too_large", cancellationToken);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);
    }

    // RTE-18: once the older system's response has reached the caller, passing the limit closes the connection.
    [Fact]
    public async Task ChunkedBodyOverTheLimitAfterTheResponseStartedClosesTheConnection()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Post("/early/upload", new WaitingContent(_earlyResponseSent.Task, _limit + (64 * 1024)));

        var failure = await Record.ExceptionAsync(async () =>
        {
            using var response = await client.SendAsync(request, cancellationToken);
            await response.Content.ReadAsStringAsync(cancellationToken);
        });

        Assert.True(failure is HttpRequestException or IOException, $"expected the connection to close, got {failure}");
        var outcome = await Gateway.Outcomes.WaitForAsync(candidate => candidate.Decision?.Route?.Id == "early", cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);
        Assert.Equal(200, outcome.UpstreamStatus);
    }

    private async Task RespondBeforeReadingTheBodyAsync(HttpContext context)
    {
        var buffer = new byte[16 * 1024];
        await context.Request.Body.ReadAtLeastAsync(buffer, 1, throwOnEndOfStream: false, context.RequestAborted);
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync("started", context.RequestAborted);
        await context.Response.Body.FlushAsync(context.RequestAborted);
        _earlyResponseSent.TrySetResult();
        try
        {
            while (await context.Request.Body.ReadAsync(buffer, context.RequestAborted) > 0)
            {
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException)
        {
            // The gateway cancelled the call when the body passed its limit.
        }
    }

    private HttpRequestMessage Post(string path, HttpContent content)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri(path, UriKind.Relative)) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _identity.Token());
        return request;
    }

    // Sends 64 KB, waits until the older system has started its response, then sends the rest, without a length.
    private sealed class WaitingContent(Task responseStarted, int totalLength) : HttpContent
    {
        private const int _first = 64 * 1024;

        protected override async Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context, CancellationToken cancellationToken)
        {
            await stream.WriteAsync(new byte[_first], cancellationToken);
            await stream.FlushAsync(cancellationToken);
            await responseStarted.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

            // Time for the gateway to pass the response's first bytes on to the caller.
            await Task.Delay(200, cancellationToken);
            await stream.WriteAsync(new byte[totalLength - _first], cancellationToken);
        }

        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override bool TryComputeLength(out long length)
        {
            length = -1;
            return false;
        }
    }
}
