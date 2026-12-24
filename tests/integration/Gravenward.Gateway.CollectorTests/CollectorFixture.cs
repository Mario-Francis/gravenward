using System.Globalization;
using System.Text;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using DotNet.Testcontainers.Containers;

namespace Gravenward.Gateway.CollectorTests;

/// <summary>
/// The OpenTelemetry Collector (contrib) at the version deploy/compose pins, receiving OTLP and writing every signal to
/// one file, <see cref="OutputPath"/>, in the collector's OTLP JSON form.
/// </summary>
public sealed class CollectorFixture : IAsyncLifetime
{
    /// <summary>The same image and tag as deploy/compose/compose.yaml, which also pins the digest.</summary>
    public const string Image = "otel/opentelemetry-collector-contrib:0.167.0";

    public const string OutputPath = "/out/telemetry.json";

    private const int _grpcPort = 4317;
    private const string _configFile = "otel-collector.yaml";

    // The collector runs as this user; the output file is made its own before the start, as the image has no folder
    // it can write in.
    private const uint _collectorUser = 10001;

    // Covers the image pull on a fresh runner.
    private static readonly TimeSpan _startTimeout = TimeSpan.FromMinutes(5);

    private readonly IContainer _container;

    public CollectorFixture()
    {
        _container = new ContainerBuilder(Image)
            .WithResourceMapping(
                File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, _configFile)),
                FilePath.Of("/etc/otelcol-contrib/config.yaml"),
                uid: 0,
                gid: 0,
                fileMode: Unix.FileMode644)
            .WithResourceMapping(
                Array.Empty<byte>(),
                FilePath.Of(OutputPath),
                uid: _collectorUser,
                gid: _collectorUser,
                fileMode: Unix.FileMode644)
            .WithPortBinding(_grpcPort, assignRandomHostPort: true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged(
                "Everything is ready", wait => wait.WithTimeout(_startTimeout)))
            .Build();
    }

    /// <summary>The OTLP/gRPC endpoint as the gateway reaches it, for <c>OTEL_EXPORTER_OTLP_ENDPOINT</c>.</summary>
    public Uri GrpcEndpoint => new(string.Create(
        CultureInfo.InvariantCulture, $"http://{_container.Hostname}:{_container.GetMappedPublicPort(_grpcPort)}"));

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(_startTimeout);
        await _container.StartAsync(timeout.Token);
    }

    public async ValueTask DisposeAsync()
    {
        await _container.DisposeAsync();
        GC.SuppressFinalize(this);
    }

    /// <summary>What the collector has written so far.</summary>
    public async Task<string> ReadOutputAsync(CancellationToken cancellationToken) =>
        Encoding.UTF8.GetString(await _container.ReadFileAsync(OutputPath, cancellationToken));
}
