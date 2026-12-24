using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-6 and RTE-19, with T20's Draft 28 client IP headers and Draft 29 dot spellings. The tests connect from
// 127.0.0.1, which one gateway trusts and the other does not.
public sealed class ForwardedHeaderTests : IAsyncLifetime
{
    private static readonly IPNetwork[] _loopbackTrusted = [IPNetwork.Parse("127.0.0.1/32")];

    private static readonly string[] _removedClientIpHeaders =
    [
        "X_Forwarded_For", "x_forwarded_host", "X-Forwarded-Port", "X-Forwarded-Server", "Forwarded", "X-Real-IP",
        "X_Real_IP", "True-Client-IP", "X-Client-IP", "CF-Connecting-IP", "X.Forwarded.For", "X.Forwarded.Proto",
        "x.forwarded_host", "X.Real.IP", "CF.Connecting.IP",
    ];

    private readonly TestIdentity _identity = new();
    private LegacyRecordsServer? _records;
    private GatewayServer? _untrusted;
    private GatewayServer? _trusted;

    private GatewayServer Untrusted => _untrusted ?? throw new InvalidOperationException("Not started.");

    private GatewayServer Trusted => _trusted ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        var policy = Policy(_records.Address);
        _untrusted = await GatewayServer.StartAsync(policy, _identity, cancellationToken);
        _trusted = await GatewayServer.StartAsync(policy, _identity, cancellationToken, _loopbackTrusted);
    }

    public async ValueTask DisposeAsync()
    {
        if (_trusted is not null)
        {
            await _trusted.DisposeAsync();
        }

        if (_untrusted is not null)
        {
            await _untrusted.DisposeAsync();
        }

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _identity.Dispose();
        GC.SuppressFinalize(this);
    }

    // RTE-6: a spoofed X-Forwarded-For from a peer that is not trusted is replaced, and so are the other two.
    [Fact]
    public async Task UntrustedPeerValuesAreOverwritten()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Untrusted.CreateClient();
        using var request = EchoRequest();
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "1.2.3.4");
        request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
        request.Headers.TryAddWithoutValidation("X-Forwarded-Host", "evil.example.test");
        request.Headers.TryAddWithoutValidation("Forwarded", "for=1.2.3.4;proto=https");

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal("records.example.test", echo.Header("X-Forwarded-Host"));
        Assert.Null(echo.Header("Forwarded"));
        var outcome = await Untrusted.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal(IPAddress.Loopback, outcome.SourceIp);
    }

    // RTE-19: lines from a trusted peer are combined, then this hop is appended; source_ip is the last address received.
    [Fact]
    public async Task TrustedPeerLinesAreCombinedAndAppendedTo()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var request =
            "GET /api/records/echo/x HTTP/1.1\r\n"
            + "Host: records.example.test\r\n"
            + $"Authorization: Bearer {_identity.Token()}\r\n"
            + "X-Forwarded-For: 198.51.100.1, 198.51.100.2\r\n"
            + "X-Forwarded-For: 203.0.113.7\r\n"
            + "X-Forwarded-Proto: https\r\n"
            + "X-Forwarded-Host: portal.example.test\r\n"
            + "X-Forwarded-Host: edge.example.test\r\n"
            + "Forwarded: for=203.0.113.7\r\n"
            + "Connection: close\r\n\r\n";

        var response = await RawHttp.SendAsync(Trusted.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        Assert.Equal("198.51.100.1, 198.51.100.2, 203.0.113.7, 127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("https, http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal("portal.example.test, edge.example.test, records.example.test", echo.Header("X-Forwarded-Host"));
        Assert.Null(echo.Header("Forwarded"));
        var outcome = await Trusted.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), outcome.SourceIp);
    }

    // RTE-19. A parse that took short IPv4 forms would read 10.1 as 10.0.0.1.
    [Theory]
    [InlineData("203.0.113.7, not-an-address")]
    [InlineData("203.0.113.7, 10.1")]
    public async Task MalformedLastEntryGivesThePeerAsSourceIp(string forwardedFor)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Trusted.CreateClient();
        using var request = EchoRequest();
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", forwardedFor);

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal(forwardedFor + ", 127.0.0.1", echo.Header("X-Forwarded-For"));
        var outcome = await Trusted.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal(IPAddress.Loopback, outcome.SourceIp);
    }

    // RTE-19
    [Fact]
    public async Task TrustedPeerWithoutHeadersSendsJustThisHop()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Trusted.CreateClient();
        using var request = EchoRequest();

        using var response = await client.SendAsync(request, cancellationToken);
        var echo = await Echo.ReadAsync(response, cancellationToken);

        Assert.Equal("127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal("records.example.test", echo.Header("X-Forwarded-Host"));
        var outcome = await Trusted.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal(IPAddress.Loopback, outcome.SourceIp);
    }

    // RTE-6 (Draft 28, Draft 29): other client IP headers, X-Forwarded-* beyond the three, and the '_' and '.'
    // spellings never reach the older system, from a trusted peer either; only the hyphen X-Forwarded-For is read and
    // appended to.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OtherClientIpHeadersNeverReachTheOlderSystem(bool trusted)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var gateway = trusted ? Trusted : Untrusted;
        var request =
            "GET /api/records/echo/x HTTP/1.1\r\n"
            + "Host: records.example.test\r\n"
            + $"Authorization: Bearer {_identity.Token()}\r\n"
            + "X-Forwarded-For: 203.0.113.7\r\n"
            + "X_Forwarded_For: 198.51.100.9\r\n"
            + "x_forwarded_host: evil.example.test\r\n"
            + "X-Forwarded-Port: 8443\r\n"
            + "X-Forwarded-Server: edge\r\n"
            + "Forwarded: for=198.51.100.9\r\n"
            + "X-Real-IP: 198.51.100.9\r\n"
            + "X_Real_IP: 198.51.100.9\r\n"
            + "True-Client-IP: 198.51.100.9\r\n"
            + "X-Client-IP: 198.51.100.9\r\n"
            + "CF-Connecting-IP: 198.51.100.9\r\n"
            + "X.Forwarded.For: 198.51.100.9\r\n"
            + "X.Forwarded.Proto: https\r\n"
            + "x.forwarded_host: evil.example.test\r\n"
            + "X.Real.IP: 198.51.100.9\r\n"
            + "CF.Connecting.IP: 198.51.100.9\r\n"
            + "Connection: close\r\n\r\n";

        var response = await RawHttp.SendAsync(gateway.MainPort, request, cancellationToken);
        var echo = Echo.Parse(response);

        foreach (var name in _removedClientIpHeaders)
        {
            Assert.False(echo.Headers.ContainsKey(name), name + " reached the older system");
        }

        Assert.Equal(trusted ? "203.0.113.7, 127.0.0.1" : "127.0.0.1", echo.Header("X-Forwarded-For"));
        Assert.Equal("http", echo.Header("X-Forwarded-Proto"));
        Assert.Equal("records.example.test", echo.Header("X-Forwarded-Host"));
        var outcome = await gateway.Outcomes.WaitForAsync(echo.Header("X-Gravenward-Request-Id")!, cancellationToken);
        Assert.Equal(trusted ? IPAddress.Parse("203.0.113.7") : IPAddress.Loopback, outcome.SourceIp);
    }

    // RTE-19: source_ip is set for requests that are refused too.
    [Fact]
    public async Task RefusedRequestStillRecordsSourceIp()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Trusted.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/nowhere", UriKind.Relative));
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "203.0.113.9");

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.NotFound, "no_route", cancellationToken);
        var outcome = await Trusted.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal(IPAddress.Parse("203.0.113.9"), outcome.SourceIp);
    }

    private static string Policy(Uri records) =>
        $$"""
        version: 1
        {{TestIdentity.IssuersYaml}}
        routes:
          - id: records
            match:
              host: records.example.test
              path_prefix: /api/records
            upstream: {{records}}
            protocol: http
            rules:
              - id: records-read
                effect: allow
                path: /api/records/**
                require: { scopes: [records.read] }
        """;

    private HttpRequestMessage EchoRequest()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/echo/x", UriKind.Relative));
        request.Headers.Host = "records.example.test";
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _identity.Token());
        return request;
    }
}
