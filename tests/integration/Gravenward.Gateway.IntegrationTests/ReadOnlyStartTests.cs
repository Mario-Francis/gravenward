using System.Net;
using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests;

// T18, NFR-5 with the built gateway as its own process: a start with nowhere to write but the audit folder, as in a
// container with a read-only root file system. HOME is a folder the process cannot write to and
// DOTNET_RUNNING_IN_CONTAINER is set, the two things ASP.NET Data Protection warns about when it keeps keys on disk,
// and ASPNETCORE_HTTP_PORTS is set as in the base image. The only warning is that anchoring is off, and nothing is
// written to HOME.
public sealed class ReadOnlyStartTests : IAsyncLifetime
{
    private const UnixFileMode _ownerAll = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private readonly TempAuditFolder _audit = new();
    private readonly DirectoryInfo _home = Directory.CreateTempSubdirectory("gravenward-home-");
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

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(_home.FullName, _ownerAll);
        }

        _home.Delete(recursive: true);
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task StartWithAReadOnlyHomeLogsNoWarningButAnchoringOff()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("HOME, Unix file modes and the stop by SIGTERM are POSIX.");
        }
        else
        {
            await StartWithAReadOnlyHomeCoreAsync();
        }
    }

    [UnsupportedOSPlatform("windows")]
    private async Task StartWithAReadOnlyHomeCoreAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        File.SetUnixFileMode(_home.FullName, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        var environment = new Dictionary<string, string>
        {
            ["HOME"] = _home.FullName,
            ["DOTNET_RUNNING_IN_CONTAINER"] = "true",
            // As the .NET base image sets it. The gateway listens only where GRAVENWARD_LISTEN says (OPS-1), and must
            // not warn that it overrides this.
            ["ASPNETCORE_HTTP_PORTS"] = "8080",
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = string.Empty,
        };
        await using var gateway = await GatewayProcess.StartReadyAsync(
            Policy(), _audit.Folder, cancellationToken, environment);
        using (var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }))
        {
            client.BaseAddress = gateway.Address;
            using var response = await client.GetAsync(
                new Uri("/api/records/health", UriKind.Relative), cancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // The stop writes out every console line still queued.
        await gateway.TerminateAsync(cancellationToken);

        var warnings = ConsoleLog.Records(gateway.Output)
            .Where(record => (string?)record["level"] is "warning" or "error" or "critical")
            .Select(Describe)
            .ToList();
        Assert.Equal("anchoring_off", string.Join(",", warnings));
        Assert.Empty(_home.EnumerateFileSystemInfos());
    }

    // The event name where there is one, else the category, so that a framework warning says where it came from.
    private static string Describe(JsonObject record) =>
        (string?)record["event"] is { Length: > 0 } name ? name : (string?)record["category"] ?? record.ToJsonString();

    private string Policy() =>
        $$"""
        version: 1
        routes:
          - id: records
            match: { path_prefix: /api/records }
            upstream: {{Records.Address}}
            protocol: http
            rules:
              - { id: health, effect: allow, methods: [GET], path: /api/records/health, public: true }
        """;
}
