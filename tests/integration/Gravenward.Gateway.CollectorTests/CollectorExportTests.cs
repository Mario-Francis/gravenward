using System.Net;
using System.Text.Json.Nodes;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Testing;

namespace Gravenward.Gateway.CollectorTests;

// T16, TEL-1 to TEL-3 with a real OpenTelemetry Collector: the built gateway, as its own process with the default
// protocol (gRPC), exports traces, metrics and operating logs, anchors among them, to the collector; each anchor has
// the body gravenward.audit.anchor (ANC-3); the trace of a valid traceparent is the one exported; and no token checked
// by a real issuer, query value, cookie or request path is in what the collector received or on the console (IDN-8,
// AUD-11, LeakProbe).
public sealed class CollectorExportTests(CollectorFixture collector) : IClassFixture<CollectorFixture>, IAsyncLifetime
{
    private const string _queryValue = "collector-leak-query-4c2e71";
    private const string _traceId = "5b8efff798038103d269b633813fc60c";
    private const string _anchorEventName = "gravenward.audit.anchor";

    private static readonly TimeSpan _exportTimeout = TimeSpan.FromSeconds(60);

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
    public async Task CollectorReceivesTracesMetricsAndLogsWithoutTokensOrQueryValues()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The stop that flushes the export is SIGTERM, a POSIX signal.");
        }

        var cancellationToken = TestContext.Current.CancellationToken;
        var environment = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = collector.GrpcEndpoint.ToString(),
            ["OTEL_METRIC_EXPORT_INTERVAL"] = "1000",
            ["GRAVENWARD_ANCHOR_INTERVAL_S"] = "1",
            [LeakProbe.Setting.Key] = LeakProbe.Setting.Value,
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Leaks.Policy(Records.Address), _audit.Folder, cancellationToken, environment);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = gateway.Address,
            Timeout = TimeSpan.FromSeconds(30),
        };

        using (var traced = new HttpRequestMessage(HttpMethod.Get, Path("/api/records/echo/x")))
        {
            traced.Headers.TryAddWithoutValidation("traceparent", $"00-{_traceId}-a3ce929d0e0e4736-01");
            using var response = await client.SendAsync(traced, cancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        await Leaks.SendAsync(client, cancellationToken);
        await gateway.TerminateAsync(cancellationToken);
        var output = await WaitForOutputAsync(cancellationToken);

        Assert.Contains("\"resourceSpans\"", output, StringComparison.Ordinal);
        Assert.Contains("\"resourceMetrics\"", output, StringComparison.Ordinal);
        Assert.Contains("\"resourceLogs\"", output, StringComparison.Ordinal);
        Assert.Contains(_traceId, output, StringComparison.Ordinal);
        Assert.Contains("gravenward.requests", output, StringComparison.Ordinal);
        Assert.Contains("gravenward.audit.anchor", output, StringComparison.Ordinal);
        var anchorBodies = AnchorBodies(output);
        Assert.NotEmpty(anchorBodies);
        Assert.All(anchorBodies, body => Assert.Equal("gravenward.audit.anchor", body));
        Assert.Contains("\"gravenward\"", output, StringComparison.Ordinal);
        Leaks.AssertNoLeak(output, "the collector's output");
        Assert.NotEmpty(ConsoleLog.Records(gateway.Output));
        Leaks.AssertNoLeak(gateway.Output, "the console output");
    }

    private static Uri Path(string pathAndQuery) => new(pathAndQuery, UriKind.Relative);

    // The body text of each anchor record (event name gravenward.audit.anchor) in the file exporter's output, one OTLP
    // JSON export a line; null for a record whose body is not a string. The last line is left out until it ends, as
    // the collector may still be writing it.
    private static List<string?> AnchorBodies(string output)
    {
        var lines = output.Split('\n');
        var bodies = new List<string?>();
        foreach (var line in lines[..^1])
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            foreach (var resourceLogs in Items(JsonNode.Parse(line), "resourceLogs"))
            {
                foreach (var scopeLogs in Items(resourceLogs, "scopeLogs"))
                {
                    foreach (var record in Items(scopeLogs, "logRecords"))
                    {
                        if (record["eventName"]?.GetValue<string>() == _anchorEventName)
                        {
                            bodies.Add(record["body"]?["stringValue"]?.GetValue<string>());
                        }
                    }
                }
            }
        }

        return bodies;
    }

    // The objects of the array member name of node, none when it has no such member.
    private static IEnumerable<JsonNode> Items(JsonNode? node, string name)
    {
        if (node?[name] is not JsonArray items)
        {
            yield break;
        }

        foreach (var item in items)
        {
            if (item is not null)
            {
                yield return item;
            }
        }
    }

    // The file exporter writes about once a second; the gateway's last export was its stop's flush.
    private async Task<string> WaitForOutputAsync(CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + _exportTimeout;
        while (true)
        {
            var output = await collector.ReadOutputAsync(cancellationToken);
            if ((output.Contains(_traceId, StringComparison.Ordinal)
                    && output.Contains("\"resourceMetrics\"", StringComparison.Ordinal)
                    && AnchorBodies(output).Count > 0)
                || DateTime.UtcNow > deadline)
            {
                return output;
            }

            await Task.Delay(500, cancellationToken);
        }
    }
}
