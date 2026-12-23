using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Http;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-9 and RTE-18 with max_body_mb: 1. T13 (deferred from T08): a Content-Length over the limit is one deny entry
// and nothing is forwarded; a chunked body over the limit is forwarded until it passes it, and its completion entry
// records body_too_large, before and after the response started.
public sealed class BodyLimitTests : IAsyncLifetime
{
    private const int _limit = 1024 * 1024;
    private const int _chunk = 64 * 1024;

    private readonly TestIdentity _identity = new();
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
        using var request = Post("/counting/upload", new ByteArrayContent(Filler(_limit + 1)));

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.RequestEntityTooLarge, "body_too_large", cancellationToken);
        Assert.Equal(0, Counting.Requests);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);

        // The rules allow it, but it is refused before forwarding: its one entry is a deny, with no completion.
        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: false, cancellationToken);
        var decision = Assert.Single(entries);
        Assert.Equal("decision", Text(decision, "type"));
        Assert.Equal("deny", Text(decision, "decision"));
        Assert.Equal("body_too_large", Text(decision, "reason"));
        Assert.Equal("counting", Text(decision, "route_id"));
        Assert.False(decision.ContainsKey("rule_id"));
    }

    // RTE-9: exactly the limit is fine.
    [Fact]
    public async Task BodyAtTheLimitIsForwarded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = Post("/api/records/echo/upload", new StreamContent(new UnknownLengthStream(Filler(_limit))));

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
        using var request = Post("/api/records/echo/upload", new StreamContent(new UnknownLengthStream(Filler(_limit + _chunk))));

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.RequestEntityTooLarge, "body_too_large", cancellationToken);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);
        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken);
        Assert.Equal("allow", Text(AuditLog.Decision(entries), "decision"));
        Assert.Equal("body_too_large", Text(AuditLog.Completion(entries), "reason"));
    }

    // RTE-18: once the older system's response has reached the caller, passing the limit closes the connection. Sent
    // over a socket, so that the rest of the body goes only after the response's status line and headers have arrived.
    [Fact]
    public async Task ChunkedBodyOverTheLimitAfterTheResponseStartedClosesTheConnection()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, Gateway.MainPort, token);
        await using var stream = client.GetStream();
        var head =
            "POST /early/upload HTTP/1.1\r\n"
            + "Host: gateway.example.test\r\n"
            + $"Authorization: Bearer {_identity.Token()}\r\n"
            + "Content-Type: application/octet-stream\r\n"
            + "Transfer-Encoding: chunked\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head), token);
        await WriteChunkAsync(stream, token);

        var (response, _) = await RawHttp.ReadHeadAsync(stream, token);
        Assert.Equal(200, response.StatusCode);
        var requestId = response.Header("X-Request-Id");
        Assert.NotNull(requestId);

        // Writing can fail once the gateway has closed the connection, and reading then ends or is reset; a connection
        // that stayed open would instead run into the timeout.
        var failure = await Record.ExceptionAsync(async () =>
        {
            for (var sent = _chunk; sent <= _limit; sent += _chunk)
            {
                await WriteChunkAsync(stream, token);
            }

            await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), token);
            var buffer = new byte[4096];
            while (await stream.ReadAsync(buffer, token) > 0)
            {
            }
        });

        Assert.True(failure is null or IOException, $"expected the connection to close, got {failure}");
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("body_too_large", outcome.Reason);
        Assert.Equal(200, outcome.UpstreamStatus);
        var completion = AuditLog.Completion(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken));
        Assert.Equal("body_too_large", Text(completion, "reason"));
        Assert.Equal(200, Number(completion, "upstream_status"));
    }

    private static async Task RespondBeforeReadingTheBodyAsync(HttpContext context)
    {
        var buffer = new byte[16 * 1024];
        await context.Request.Body.ReadAtLeastAsync(buffer, 1, throwOnEndOfStream: false, context.RequestAborted);
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync("started", context.RequestAborted);
        await context.Response.Body.FlushAsync(context.RequestAborted);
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

    // One 64 KB chunk of the request body.
    private static async Task WriteChunkAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(_chunk.ToString("x", CultureInfo.InvariantCulture) + "\r\n"), cancellationToken);
        await stream.WriteAsync(Filler(_chunk), cancellationToken);
        await stream.WriteAsync("\r\n"u8.ToArray(), cancellationToken);
    }

    // Printable, so that the echo service's JSON copy of the body stays the size of the body.
    private static byte[] Filler(int length)
    {
        var bytes = new byte[length];
        bytes.AsSpan().Fill((byte)'a');
        return bytes;
    }

    private HttpRequestMessage Post(string path, HttpContent content)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri(path, UriKind.Relative)) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _identity.Token());
        return request;
    }
}
