using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;

namespace Gravenward.Gateway.Tests.Telemetry;

// T16, TEL-1 to TEL-4: export is off, with no providers at all, without OTEL_EXPORTER_OTLP_ENDPOINT or with
// OTEL_SDK_DISABLED=true; when it is on, traces, metrics and logs go to the one endpoint, each to its own path for
// OTLP/HTTP, and the stop's flush sends what is left. A log record keeps its exception's type only (AUD-11).
[Collection(nameof(ProcessWideTelemetry))]
public sealed class TelemetryExportTests
{
    [Fact]
    public void NoEndpointBuildsNoProviders()
    {
        using var export = TelemetryExport.Create(Settings(endpoint: null));

        Assert.Same(TelemetryExport.Off, export);
        Assert.False(export.IsOn);
        Assert.Null(export.LoggerProvider);
    }

    [Fact]
    public void SdkDisabledBuildsNoProvidersEvenWithAnEndpoint()
    {
        using var export = TelemetryExport.Create(Settings(new Uri("http://127.0.0.1:9"), sdkDisabled: true));

        Assert.Same(TelemetryExport.Off, export);
        Assert.Null(export.LoggerProvider);
    }

    [Fact]
    public async Task OffShutsDownAtOnce()
    {
        Assert.True(await TelemetryExport.Off.ShutdownAsync(TimeSpan.FromSeconds(5)));
    }

    [Theory]
    [InlineData(nameof(OtlpSignal.Traces), "http://collector:4318/v1/traces")]
    [InlineData(nameof(OtlpSignal.Metrics), "http://collector:4318/v1/metrics")]
    [InlineData(nameof(OtlpSignal.Logs), "http://collector:4318/v1/logs")]
    public void HttpProtobufAddsEachSignalsPath(string signal, string expected)
    {
        var options = OtlpEndpoints.Options(
            new Uri("http://collector:4318"), OtlpExportProtocol.HttpProtobuf, Enum.Parse<OtlpSignal>(signal));

        Assert.Equal(OtlpExportProtocol.HttpProtobuf, options.Protocol);
        Assert.Equal(new Uri(expected), options.Endpoint);
    }

    // Section 8: the default protocol is gRPC, set explicitly, with the endpoint as it is.
    [Theory]
    [InlineData(nameof(OtlpSignal.Traces))]
    [InlineData(nameof(OtlpSignal.Metrics))]
    [InlineData(nameof(OtlpSignal.Logs))]
    public void GrpcIsTheDefaultAndTakesTheEndpointAsItIs(string signal)
    {
        var options = OtlpEndpoints.Options(
            new Uri("http://collector:4317"), protocol: null, Enum.Parse<OtlpSignal>(signal));

        Assert.Equal(OtlpExportProtocol.Grpc, options.Protocol);
        Assert.Equal(new Uri("http://collector:4317"), options.Endpoint);
    }

    [Fact]
    public async Task TracesMetricsAndLogsGoToTheOneEndpoint()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var collector = await FakeOtlpCollector.StartAsync(cancellationToken);
        var export = TelemetryExport.Create(Settings(collector.Endpoint, protocol: OtlpExportProtocol.HttpProtobuf));
        try
        {
            Assert.True(export.IsOn);
            using (GatewayTelemetry.ActivitySource.StartActivity("GET api", ActivityKind.Server))
            {
            }

            using var meter = new Meter(GatewayTelemetry.Name);
            new GatewayMetrics(meter).RecordRequest("api", "allow", "allowed", TimeSpan.FromMilliseconds(3));
            var logger = export.LoggerProvider!.CreateLogger("Gravenward.Gateway.Tests");
            logger.Log(
                LogLevel.Warning,
                new EventId(1, "test_record"),
                "a test record",
                new InvalidOperationException("secret-in-the-exception"),
                static (state, _) => state);

            Assert.True(await export.ShutdownAsync(TimeSpan.FromSeconds(5)), "the flush did not end in time");
        }
        finally
        {
            export.Dispose();
        }

        var received = collector.Received;
        Assert.Contains(received, request => request.Path == "/v1/traces");
        Assert.Contains(received, request => request.Path == "/v1/metrics");
        var text = string.Concat(received
            .Where(request => request.Path == "/v1/logs")
            .Select(request => Encoding.UTF8.GetString(request.Body.Span)));
        Assert.Contains("a test record", text, StringComparison.Ordinal);
        Assert.Contains(typeof(InvalidOperationException).FullName!, text, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-in-the-exception", text, StringComparison.Ordinal);
        Assert.All(received, request => Assert.Equal("POST", request.Method));
    }

    // The traces, metrics, operating logs and anchors of one process name the same service instance.
    [Fact]
    public async Task EverySignalAndTheAnchorsCarryTheSameServiceInstanceId()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var collector = await FakeOtlpCollector.StartAsync(cancellationToken);
        using var anchorMeter = new Meter(AnchorMetrics.MeterName);
        var export = TelemetryExport.Create(Settings(collector.Endpoint, protocol: OtlpExportProtocol.HttpProtobuf));
        var anchors = AnchorExport.CreateOtlp(
            collector.Endpoint, OtlpExportProtocol.HttpProtobuf, new AnchorMetrics(anchorMeter));
        try
        {
            using (GatewayTelemetry.ActivitySource.StartActivity("GET api", ActivityKind.Server))
            {
            }

            using var meter = new Meter(GatewayTelemetry.Name);
            new GatewayMetrics(meter).RecordRequest("api", "allow", "allowed", TimeSpan.FromMilliseconds(3));
            export.LoggerProvider!.CreateLogger("Gravenward.Gateway.Tests").Log(
                LogLevel.Information, new EventId(1, "test_record"), "a test record", null, static (state, _) => state);
            Assert.True(anchors.Emit(new AuditSyncPoint("instance-1", 1, new string('a', 64), "2026-12-24T00:00:00Z")));

            Assert.True(anchors.Shutdown(TimeSpan.FromSeconds(5)), "the anchors' flush did not end in time");
            Assert.True(await export.ShutdownAsync(TimeSpan.FromSeconds(5)), "the flush did not end in time");
        }
        finally
        {
            anchors.Dispose();
            export.Dispose();
        }

        var received = collector.Received;
        var id = Encoding.UTF8.GetBytes(TelemetryExport.ServiceInstanceId);
        Assert.Contains(received, request => request.Path == "/v1/traces");
        Assert.Contains(received, request => request.Path == "/v1/metrics");
        Assert.Contains(received, request => request.Path == "/v1/logs" && Holds(request, "test_record"));
        Assert.Contains(received, request => request.Path == "/v1/logs" && Holds(request, AnchorExport.EventName));
        Assert.All(received, request =>
        {
            Assert.True(Holds(request, "service.instance.id"), $"{request.Path} has no service.instance.id");
            Assert.True(request.Body.Span.IndexOf(id) >= 0, $"{request.Path} names another service instance");
        });
    }

    [Fact]
    public void ExceptionKeepsOnlyItsType()
    {
        var processor = new ExceptionTypeOnlyProcessor();
        var exported = new List<(Exception? Exception, string? Type)>();
        using var factory = LoggerFactory.Create(logging => logging.AddOpenTelemetry(options =>
        {
            options.AddProcessor(processor);
            options.AddProcessor(new Inspect(record => exported.Add((record.Exception, TypeOf(record)))));
        }));

        factory.CreateLogger("test").Log(
            LogLevel.Error, default, "failed", new IOException("token abc.def.ghi"), static (state, _) => state);

        var (exception, type) = Assert.Single(exported);
        Assert.Null(exception);
        Assert.Equal("System.IO.IOException", type);
    }

    private static bool Holds(OtlpRequest request, string text) =>
        request.Body.Span.IndexOf(Encoding.UTF8.GetBytes(text)) >= 0;

    private static string? TypeOf(LogRecord record) =>
        record.Attributes?
            .FirstOrDefault(attribute => attribute.Key == ExceptionTypeOnlyProcessor.ExceptionTypeAttribute)
            .Value as string;

    private static GatewaySettings Settings(
        Uri? endpoint, OtlpExportProtocol? protocol = null, bool sdkDisabled = false) => new(
        GatewaySettings.DefaultClockSkewSeconds,
        allowHttpIssuers: false,
        new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultListenPort),
        new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultHealthListenPort),
        [],
        otlpEndpoint: endpoint,
        otlpProtocol: protocol,
        sdkDisabled: sdkDisabled);

    // Sees each record after the processors before it.
    private sealed class Inspect(Action<LogRecord> inspect) : OpenTelemetry.BaseProcessor<LogRecord>
    {
        public override void OnEnd(LogRecord data) => inspect(data);
    }
}
