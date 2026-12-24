using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Testing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T13 with the built gateway as its own process, as it runs in a container. OPS-3: after SIGTERM the request in flight
// finishes, its completion entry is written, and the last entry is gateway_stop. Deferred from T07, IDN-12 end to end:
// an http:// issuer with GRAVENWARD_ALLOW_HTTP_ISSUERS=true prints the startup warning, gateway_start records the
// setting, and its tokens are checked and recorded. T15: without an OTLP endpoint, the warning that anchoring is off.
// T16: the console output is JSON lines (TEL-3).
public sealed class ProcessAuditTests : IAsyncLifetime
{
    private const string _httpIssuersWarning =
        "GRAVENWARD_ALLOW_HTTP_ISSUERS=true allows http:// issuer authorities; use it only for demos and tests";

    private const string _anchoringOffWarning = "anchoring is off: OTEL_EXPORTER_OTLP_ENDPOINT is not set (ANC-3)";

    private readonly TempAuditFolder _audit = new();
    private LegacyRecordsServer? _records;
    private HttpIdentityProvider? _identity;

    private LegacyRecordsServer Records => _records ?? throw new InvalidOperationException("Not started.");

    private HttpIdentityProvider Identity => _identity ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _identity = await HttpIdentityProvider.StartAsync(cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_identity is not null)
        {
            await _identity.DisposeAsync();
        }

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task LastEntryAfterSigtermIsGatewayStopAfterTheRequestInFlight()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("SIGTERM is a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = await GatewayProcess.StartReadyAsync(Policy(issuers: string.Empty), _audit.Folder, cancellationToken);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = gateway.Address, Timeout = TimeSpan.FromSeconds(30) };
        var inFlight = client.GetAsync(new Uri("/api/records/slow?delay_ms=2000", UriKind.Relative), cancellationToken);

        // The decision entry is written before the request is forwarded, so the request is with the older system.
        await AuditLog.WaitUntilAsync(_audit.Folder, log => log.Any(AuditLog.IsDecision), cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        using var response = await inFlight;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(gateway.HasExited);
        Assert.DoesNotContain("gateway_stop was not written", gateway.Output, StringComparison.Ordinal);

        // TEL-3: every console line, the host's own lifecycle lines among them, is one JSON record.
        Assert.Contains(
            ConsoleLog.Records(gateway.Output),
            record => (string?)record["category"] == "Microsoft.Hosting.Lifetime");

        // The whole folder verifies as one chain (AUD-3, AUD-4), and ends with nothing after gateway_stop.
        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("gateway_stop", Text(entries[^1], "type"));
        Assert.Equal("decision,completion,gateway_stop", Types(entries.Skip(entries.Count - 3)));
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.Equal(requestId, Text(entries[^2], "request_id"));
        Assert.Equal("allowed", Text(entries[^2], "reason"));
        Assert.Equal(200, Number(entries[^2], "upstream_status"));
    }

    [Fact]
    public async Task HttpIssuerRunPrintsTheWarningAndIsRecorded()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var environment = new Dictionary<string, string> { ["GRAVENWARD_ALLOW_HTTP_ISSUERS"] = "true" };
        await using var gateway = await GatewayProcess.StartReadyAsync(Policy(Identity.IssuersYaml), _audit.Folder, cancellationToken, environment);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = gateway.Address, Timeout = TimeSpan.FromSeconds(30) };
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/records/R-2001", UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Identity.Token());

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var warning = ConsoleLog.Event(gateway.Output, "http_issuers_allowed");
        Assert.Equal("warning", (string?)warning["level"]);
        Assert.Equal(_httpIssuersWarning, (string?)warning["message"]);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        var entries = await AuditLog.WaitUntilAsync(
            _audit.Folder, log => AuditLog.OfRequest(log, requestId).Count == 2, cancellationToken);
        // A start that was tried again on other ports may have written more than one gateway_start.
        var gatewayStart = entries.Last(entry => Text(entry, "type") == "gateway_start");
        Assert.True(gatewayStart["allow_http_issuers"]!.GetValue<bool>());
        var decision = AuditLog.Decision(AuditLog.OfRequest(entries, requestId));
        Assert.Equal(HttpIdentityProvider.Name, Text(decision["caller"]!.AsObject(), "issuer"));
        Assert.Equal("allow", Text(decision, "decision"));
    }

    // T15, ANC-3 and TEL-4: without OTEL_EXPORTER_OTLP_ENDPOINT the gateway works, says that anchoring is off, and
    // writes no anchor_emitted entry.
    [Fact]
    public async Task GatewayWithoutAnOtlpEndpointSaysThatAnchoringIsOff()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var environment = new Dictionary<string, string> { ["OTEL_EXPORTER_OTLP_ENDPOINT"] = string.Empty };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(issuers: string.Empty), _audit.Folder, cancellationToken, environment);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = gateway.Address,
            Timeout = TimeSpan.FromSeconds(30),
        };

        using var response = await client.GetAsync(
            new Uri("/api/records/slow?delay_ms=0", UriKind.Relative), cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var warning = ConsoleLog.Event(gateway.Output, "anchoring_off");
        Assert.Equal("warning", (string?)warning["level"]);
        Assert.Equal("Gravenward.Gateway.Anchoring.AnchorService", (string?)warning["category"]);
        Assert.Equal(_anchoringOffWarning, (string?)warning["message"]);
        Assert.DoesNotContain(AuditLog.Read(_audit.Folder), entry => Text(entry, "type") == "anchor_emitted");
    }

    private string Policy(string issuers) =>
        $$"""
        version: 1
        {{issuers}}
        routes:
          - id: records
            match: { path_prefix: /api/records }
            upstream: {{Records.Address}}
            protocol: http
            rules:
              - { id: slow, effect: allow, methods: [GET], path: /api/records/slow, public: true }
              - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
        """;
}
