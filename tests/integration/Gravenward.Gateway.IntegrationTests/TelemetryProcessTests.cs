using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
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
// reached costs neither requests nor the stop. IDN-8, AUD-11: tokens checked by a real issuer, a query value, a cookie
// and the request path appear neither on the console nor in what is exported (LeakProbe).
public sealed class TelemetryProcessTests : IAsyncLifetime
{
    private const string _queryValue = "leak-query-value-5e1d93";
    private const string _traceId = "0af7651916cd43dd8448eb211c80319c";
    private const string _parentId = "b7ad6b7169203331";

    private static readonly TimeSpan _stopLimit = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan _requestLimit = TimeSpan.FromSeconds(5);

    private readonly TempAuditFolder _audit = new();
    private LegacyRecordsServer? _records;
    private HttpIdentityProvider? _identity;
    private LeakProbe? _leaks;

    private LegacyRecordsServer Records => _records ?? throw new InvalidOperationException("Not started.");

    private LeakProbe Leaks => _leaks ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _identity = await HttpIdentityProvider.StartAsync(cancellationToken);
        _leaks = new LeakProbe(_identity, _queryValue);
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
            [LeakProbe.Setting.Key] = LeakProbe.Setting.Value,
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Leaks.Policy(Records.Address), _audit.Folder, cancellationToken, environment);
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

        await Leaks.SendAsync(client, cancellationToken);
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

        // The IDN-12 warning is written before the host exists, and sent over OTLP once it does; once on the console.
        Assert.Contains("http_issuers_allowed", logs, StringComparison.Ordinal);
        Assert.Equal("warning", (string?)ConsoleLog.Event(gateway.Output, "http_issuers_allowed")["level"]);
        Leaks.AssertNoLeak(gateway.Output, "the console output");
        Leaks.AssertNoLeak(Encoding.UTF8.GetString(Bodies(received, prefix: "/")), "what was exported");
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

        // The first requests also pay for the connection and the JIT; they are not timed.
        for (var i = 0; i < 3; i++)
        {
            using var warmUp = await client.GetAsync(Path("/api/records/echo/x"), cancellationToken);
            Assert.Equal(HttpStatusCode.OK, warmUp.StatusCode);
        }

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

        // Well under the exporter's own 10 s timeout, which is what a request waiting for an export would take, and
        // loose enough for a busy CI runner.
        Assert.True(slowest < _requestLimit, $"a request took {slowest.TotalMilliseconds} ms");
        Assert.True(stop.Elapsed < _stopLimit, $"the stop took {stop.Elapsed.TotalSeconds} s");
        Assert.Equal("gateway_stop", Text(ReadFolderChain(_audit.Folder)[^1], "type"));
    }

    // IDN-8, AUD-11 without export: tokens with a bad signature and expired, a valid one allowed and one to an older
    // system that does not answer, each with a query value and a cookie, and nothing of them on the console.
    [Fact]
    public async Task ConsoleHoldsNoTokenOrQueryValue()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        var environment = new Dictionary<string, string> { [LeakProbe.Setting.Key] = LeakProbe.Setting.Value };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Leaks.Policy(Records.Address), _audit.Folder, cancellationToken, environment);
        using var client = Client(gateway);

        await Leaks.SendAsync(client, cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        Assert.NotEmpty(ConsoleLog.Records(gateway.Output));
        Leaks.AssertNoLeak(gateway.Output, "the console output");
    }

    // TEL-3: an exception that escapes the host's build, here the exporter's refusal of a malformed
    // OTEL_EXPORTER_OTLP_HEADERS, is one critical JSON line with its type only, never the runtime's own text or the
    // header's value, and the exit code is 1.
    [Fact]
    public async Task MalformedOtlpHeadersStopStartupWithOneJsonLine()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        const string header = "header-without-a-value-7c41e0";
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = string.Create(
                CultureInfo.InvariantCulture, $"http://127.0.0.1:{LoopbackPorts.Closed()}"),
            ["OTEL_EXPORTER_OTLP_HEADERS"] = header,
        };

        var (exitCode, output) = await GatewayProcess.RunUntilExitAsync(
            Policy(), _audit.Folder, cancellationToken, environment);

        Assert.Equal(1, exitCode);
        var failed = Assert.Single(ConsoleLog.Records(output), record => (string?)record["event"] == "startup_failed");
        Assert.Equal("critical", (string?)failed["level"]);
        Assert.False(string.IsNullOrEmpty((string?)failed["exception"]), "the line names no exception type");
        Assert.DoesNotContain(header, output, StringComparison.Ordinal);
    }

    // TEL-3: a main port already in use fails the host's start; that is one critical JSON line, every other line is
    // JSON too, and the exit code is 1.
    [Fact]
    public async Task PortInUseStopsTheGatewayWithOneJsonLine()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var taken = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        taken.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        taken.Listen();
        var environment = new Dictionary<string, string>
        {
            ["GRAVENWARD_LISTEN"] = string.Create(
                CultureInfo.InvariantCulture, $"127.0.0.1:{((IPEndPoint)taken.LocalEndPoint!).Port}"),
        };

        var (exitCode, output) = await GatewayProcess.RunUntilExitAsync(
            Policy(), _audit.Folder, cancellationToken, environment);

        Assert.Equal(1, exitCode);
        var failed = Assert.Single(ConsoleLog.Records(output), record => (string?)record["event"] == "host_failed");
        Assert.Equal("critical", (string?)failed["level"]);
        Assert.False(string.IsNullOrEmpty((string?)failed["exception"]), "the line names no exception type");
    }

    // TEL-3: the SDK's own diagnostics, asked for on stdout and stderr with every variable's value, are turned off
    // before the SDK starts: each setting is named in one warning, every line is JSON, and the endpoint, here with a
    // path of its own, is nowhere on the console, though every export to it fails.
    [Fact]
    public async Task SdkDiagnosticsSettingsAreRemovedBeforeTheSdkStarts()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        const string endpointPath = "otlp-path-marker-91d2";
        string[] settings =
        [
            "OTEL_DOTNET_SELF_DIAGNOSTICS_ENV_VARS",
            "OTEL_DOTNET_SELF_DIAGNOSTICS_SINKS",
            "OTEL_LOG_LEVEL",
        ];
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = string.Create(
                CultureInfo.InvariantCulture, $"http://127.0.0.1:{LoopbackPorts.Closed()}/{endpointPath}"),
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_METRIC_EXPORT_INTERVAL"] = "500",
            ["GRAVENWARD_ANCHOR_INTERVAL_S"] = "1",
            [settings[0]] = "all",
            [settings[1]] = "stdout,stderr",
            [settings[2]] = "debug",
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(), _audit.Folder, cancellationToken, environment);
        using var client = Client(gateway);

        using (var response = await client.GetAsync(Path("/api/records/echo/x"), cancellationToken))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // Several failed exports of every signal.
        await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken);
        await gateway.TerminateAsync(cancellationToken);

        var ignored = ConsoleLog.Records(gateway.Output)
            .Where(record => (string?)record["event"] == "otel_diagnostics_ignored")
            .Select(record => (string?)record["message"] ?? string.Empty)
            .ToList();
        Assert.Equal(settings.Length, ignored.Count);
        for (var i = 0; i < settings.Length; i++)
        {
            Assert.StartsWith(settings[i] + " is ignored", ignored[i], StringComparison.Ordinal);
        }

        Assert.DoesNotContain(endpointPath, gateway.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("stdout,stderr", gateway.Output, StringComparison.Ordinal);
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
