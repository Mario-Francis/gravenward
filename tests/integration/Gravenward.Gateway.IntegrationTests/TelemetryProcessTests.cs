using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Testing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T16 with the built gateway as its own process, so that each run has the environment it is given. Section 8: one
// endpoint carries traces, metrics and logs, anchors included, and the per-signal OTEL_EXPORTER_OTLP_*_ENDPOINT and
// *_PROTOCOL variables send nothing anywhere else. TEL-1: the trace of a valid traceparent spans the gateway and the
// older system. TEL-4: OTEL_SDK_DISABLED=true exports nothing and anchors nothing, and a collector that cannot be
// reached costs neither requests nor the stop. IDN-8, AUD-11: a token and a query value appear neither on the console
// nor in what is exported.
public sealed class TelemetryProcessTests : IAsyncLifetime
{
    // A test-only token: three base64url parts, none of them anything real.
    private const string _token =
        "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlbGVtZXRyeS10ZXN0In0"
        + ".eyJzdWIiOiJ0ZWxlbWV0cnktbGVhay1zdWJqZWN0IiwiZXhwIjo0MTAyNDQ0ODAwfQ"
        + ".dGVsZW1ldHJ5LWxlYWstc2lnbmF0dXJlLW5vdC12YWxpZA";

    private const string _queryValue = "leak-query-value-5e1d93";
    private const string _traceId = "0af7651916cd43dd8448eb211c80319c";
    private const string _parentId = "b7ad6b7169203331";

    private static readonly TimeSpan _stopLimit = TimeSpan.FromSeconds(20);

    private readonly TempAuditFolder _audit = new();
    private LegacyRecordsServer? _records;

    private LegacyRecordsServer Records => _records ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        _records = await LegacyRecordsServer.StartAsync(TestContext.Current.CancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task EverySignalGoesToTheOneEndpointAndNoWhereElse()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop that flushes the export is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        await using var main = await FakeOtlpCollector.StartAsync(cancellationToken);
        await using var other = await FakeOtlpCollector.StartAsync(cancellationToken);
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = main.Endpoint.ToString(),
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"] = new Uri(other.Endpoint, "v1/traces").ToString(),
            ["OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"] = new Uri(other.Endpoint, "v1/metrics").ToString(),
            ["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] = new Uri(other.Endpoint, "v1/logs").ToString(),
            ["OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"] = "http/protobuf",
            ["OTEL_EXPORTER_OTLP_METRICS_PROTOCOL"] = "http/protobuf",
            ["OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"] = "http/protobuf",
            ["OTEL_METRIC_EXPORT_INTERVAL"] = "1000",
            ["GRAVENWARD_ANCHOR_INTERVAL_S"] = "1",
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(), _audit.Folder, cancellationToken, environment);
        using var client = Client(gateway);

        // TEL-1: the older system is sent the gateway's own traceparent in the caller's trace.
        using var traced = new HttpRequestMessage(HttpMethod.Get, Path("/api/records/echo/x"));
        traced.Headers.TryAddWithoutValidation("traceparent", $"00-{_traceId}-{_parentId}-01");
        using var tracedResponse = await client.SendAsync(traced, cancellationToken);
        var echo = await Echo.ReadAsync(tracedResponse, cancellationToken);
        var sent = echo.Header("traceparent");
        Assert.NotNull(sent);
        Assert.StartsWith($"00-{_traceId}-", sent, StringComparison.Ordinal);
        Assert.DoesNotContain(_parentId, sent, StringComparison.Ordinal);

        await SendLeakingRequestsAsync(client, cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        var received = main.Received;
        Assert.Contains(received, request => request.Path == "/v1/traces");
        Assert.Contains(received, request => request.Path == "/v1/metrics");
        Assert.Contains(received, request => request.Path == "/v1/logs");
        Assert.Empty(other.Received);

        var traces = Bodies(received, "/v1/traces");
        Assert.True(Contains(traces, Convert.FromHexString(_traceId)), "the caller's trace was not exported");
        var metrics = Encoding.UTF8.GetString(Bodies(received, "/v1/metrics"));
        foreach (var name in new[]
        {
            "gravenward.requests",
            "gravenward.request.duration",
            "gravenward.upstream.duration",
            "gravenward.audit.write.duration",
            "gravenward.audit.queue.length",
            "gravenward.audit.disk.available",
            "gravenward.audit.denies_dropped",
        })
        {
            Assert.Contains(name, metrics, StringComparison.Ordinal);
        }

        var logs = Encoding.UTF8.GetString(Bodies(received, "/v1/logs"));
        Assert.Contains("gravenward.audit.anchor", logs, StringComparison.Ordinal);
        Assert.Contains("Microsoft.Hosting.Lifetime", logs, StringComparison.Ordinal);
        AssertNoLeak(gateway.Output, "the console output");
        AssertNoLeak(Encoding.UTF8.GetString(Bodies(received, prefix: "/")), "what was exported");
        Assert.Contains(ReadFolderChain(_audit.Folder), entry => Text(entry, "type") == "anchor_emitted");
    }

    // Section 8: OTEL_SDK_DISABLED=true is the same as no endpoint, and the warning names the cause, not the URL.
    [Fact]
    public async Task SdkDisabledExportsNothingAndAnchorsNothing()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop that flushes the export is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        await using var collector = await FakeOtlpCollector.StartAsync(cancellationToken);
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = collector.Endpoint.ToString(),
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_SDK_DISABLED"] = "true",
            ["OTEL_METRIC_EXPORT_INTERVAL"] = "1000",
            ["GRAVENWARD_ANCHOR_INTERVAL_S"] = "1",
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(), _audit.Folder, cancellationToken, environment);
        using var client = Client(gateway);

        using (var response = await client.GetAsync(Path("/api/records/echo/x"), cancellationToken))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // Several anchor intervals and metric exports.
        await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        Assert.Empty(collector.Received);
        var warning = ConsoleLog.Event(gateway.Output, "anchoring_off");
        Assert.Equal("anchoring is off: OTEL_SDK_DISABLED is true (ANC-3)", (string?)warning["message"]);
        Assert.DoesNotContain(collector.Endpoint.Authority, gateway.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(ReadFolderChain(_audit.Folder), entry => Text(entry, "type") == "anchor_emitted");
    }

    // TEL-4: export on, collector gone. Requests are answered at once, and the stop still ends in time (DEP-2).
    [Fact]
    public async Task UnreachableCollectorCostsNeitherRequestsNorTheStop()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = string.Create(
                CultureInfo.InvariantCulture, $"http://127.0.0.1:{LoopbackPorts.Closed()}"),
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_METRIC_EXPORT_INTERVAL"] = "1000",
            ["GRAVENWARD_ANCHOR_INTERVAL_S"] = "1",
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(), _audit.Folder, cancellationToken, environment);
        using var client = Client(gateway);

        var slowest = TimeSpan.Zero;
        var traffic = Stopwatch.StartNew();
        while (traffic.Elapsed < TimeSpan.FromSeconds(3))
        {
            var one = Stopwatch.StartNew();
            using var response = await client.GetAsync(Path("/api/records/echo/x"), cancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            slowest = one.Elapsed > slowest ? one.Elapsed : slowest;
        }

        var stop = Stopwatch.StartNew();
        await gateway.TerminateAsync(cancellationToken);

        Assert.True(slowest < TimeSpan.FromSeconds(1), $"a request took {slowest.TotalMilliseconds} ms");
        Assert.True(stop.Elapsed < _stopLimit, $"the stop took {stop.Elapsed.TotalSeconds} s");
        Assert.Equal("gateway_stop", Text(ReadFolderChain(_audit.Folder)[^1], "type"));
    }

    // IDN-8, AUD-11 without export: a denied request with a token and a query value, an allowed one with a query
    // value, and nothing of either on the console.
    [Fact]
    public async Task ConsoleHoldsNoTokenOrQueryValue()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = await GatewayProcess.StartReadyAsync(Policy(), _audit.Folder, cancellationToken);
        using var client = Client(gateway);

        await SendLeakingRequestsAsync(client, cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        Assert.NotEmpty(ConsoleLog.Records(gateway.Output));
        AssertNoLeak(gateway.Output, "the console output");
    }

    private static async Task SendLeakingRequestsAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using var denied = new HttpRequestMessage(
            HttpMethod.Get, Path($"/api/records/R-2001?secret={_queryValue}"));
        denied.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        denied.Headers.TryAddWithoutValidation("Cookie", $"session={_queryValue}");
        using (var response = await client.SendAsync(denied, cancellationToken))
        {
            Assert.True(
                (int)response.StatusCode is >= 400 and < 500, $"the request was answered {response.StatusCode}");
        }

        using var allowed = new HttpRequestMessage(
            HttpMethod.Get, Path($"/api/records/echo/x?secret={_queryValue}"));
        allowed.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        using (var response = await client.SendAsync(allowed, cancellationToken))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    private static void AssertNoLeak(string text, string where)
    {
        Assert.False(text.Contains(_queryValue, StringComparison.Ordinal), $"{where} holds the query value");
        foreach (var part in _token.Split('.'))
        {
            Assert.False(text.Contains(part, StringComparison.Ordinal), $"{where} holds part of the token");
        }
    }

    private static byte[] Bodies(IReadOnlyList<OtlpRequest> received, string? path = null, string? prefix = null)
    {
        using var all = new MemoryStream();
        foreach (var request in received.Where(request => (path is null || request.Path == path)
            && (prefix is null || request.Path.StartsWith(prefix, StringComparison.Ordinal))))
        {
            all.Write(request.Body.Span);
        }

        return all.ToArray();
    }

    private static bool Contains(byte[] haystack, byte[] needle) => haystack.AsSpan().IndexOf(needle) >= 0;

    private static Uri Path(string pathAndQuery) => new(pathAndQuery, UriKind.Relative);

    private static HttpClient Client(GatewayProcess gateway) => new(new SocketsHttpHandler { UseProxy = false })
    {
        BaseAddress = gateway.Address,
        Timeout = TimeSpan.FromSeconds(30),
    };

    private string Policy() =>
        $$"""
        version: 1
        routes:
          - id: records
            match: { path_prefix: /api/records }
            upstream: {{Records.Address}}
            protocol: http
            rules:
              - { id: echo, effect: allow, path: /api/records/echo/**, public: true }
        """;
}
