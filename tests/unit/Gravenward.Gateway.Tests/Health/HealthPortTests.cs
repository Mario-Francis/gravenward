using System.Net;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.Tests.Health;

// T08: OPS-2 the health endpoints answer only on the health port, with the real host and Kestrel.
public sealed class HealthPortTests : IDisposable
{
    private const string _authority = "https://idp.example.test/realms/x";
    private const string _noRoutePattern = """\A\{"error":"no_route","request_id":"[0-9A-HJKMNP-TV-Z]{26}"\}\z""";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        $$"""
        version: 1
        issuers:
          - name: idp
            authority: {{_authority}}
            audiences: [{{TestTokens.Audience}}]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """,
        "test-policy.yaml");

    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(10);

    // The writer checks the folder every 5 s, and after a fault tries again every 5 s (T12).
    private static readonly TimeSpan _auditCheckTimeout = TimeSpan.FromSeconds(15);

    private readonly TestKey _key = TestKey.Rsa("k1");
    private readonly HttpClient _client = new(new SocketsHttpHandler { UseProxy = false }) { Timeout = _timeout };
    private readonly TempAuditFolder _audit = new();

    public void Dispose()
    {
        _client.Dispose();
        _key.Dispose();
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task HealthPathsAreServedOnlyOnTheHealthPort()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var idp = new FakeIdentityProvider("idp", _authority, _key);
        await using var host = await StartAsync(idp);
        var (main, health) = (host.Ports[0], host.Ports[1]);

        var live = await GetAsync(health, "/healthz/live");
        Assert.Equal(HttpStatusCode.OK, live.Status);
        Assert.Equal("""{"status":"live"}""", live.Body);
        Assert.Equal("application/json; charset=utf-8", live.ContentType);

        Assert.True(await WaitUntilReadyAsync(health), "the gateway did not become ready");

        foreach (var path in new[] { "/healthz/live", "/healthz/ready" })
        {
            var onMain = await GetAsync(main, path);
            Assert.Equal(HttpStatusCode.NotFound, onMain.Status);
            Assert.Matches(_noRoutePattern, onMain.Body);
        }

        // The Host header is the caller's to choose, so it must not reach the health endpoints.
        using var spoofed = new HttpRequestMessage(HttpMethod.Get, Url(main, "/healthz/live"));
        spoofed.Headers.Host = $"127.0.0.1:{health}";
        using var spoofedResponse = await _client.SendAsync(spoofed, cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, spoofedResponse.StatusCode);

        var unknown = await GetAsync(health, "/api/items");
        Assert.Equal(HttpStatusCode.NotFound, unknown.Status);
        Assert.Matches(_noRoutePattern, unknown.Body);
    }

    [Fact]
    public async Task UnreachableIssuerIsLiveButNotReady()
    {
        var idp = new FakeIdentityProvider("idp", _authority, _key) { Unreachable = true };
        await using var host = await StartAsync(idp);
        var health = host.Ports[1];

        var live = await GetAsync(health, "/healthz/live");
        var ready = await GetAsync(health, "/healthz/ready");

        Assert.Equal(HttpStatusCode.OK, live.Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.Status);
        Assert.Equal("""{"status":"not_ready"}""", ready.Body);
    }

    // T11: OPS-2, AUD-13. Not ready while another holder has the audit lock, even with every issuer loaded; ready once
    // the lock is free, with the chain started.
    [Fact]
    public async Task NotReadyUntilTheAuditLockIsFree()
    {
        var held = new FileStream(Path.Combine(_audit.Folder, "gravenward.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            var idp = new FakeIdentityProvider("idp", _authority, _key);
            await using var host = await StartAsync(idp);
            var health = host.Ports[1];
            var registry = host.App.Services.GetRequiredService<IssuerRegistry>();
            var writer = host.App.Services.GetRequiredService<AuditWriter>();
            Assert.True(await WaitUntilAsync(() => registry.AllLoaded), "the issuer did not load");
            Assert.True(await WaitUntilAsync(() => writer.State.Status == AuditWriterStatus.WaitingForLock), "the writer is not waiting");

            Assert.Equal(HttpStatusCode.OK, (await GetAsync(health, "/healthz/live")).Status);
            var ready = await GetAsync(health, "/healthz/ready");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.Status);
            Assert.Equal("""{"status":"not_ready"}""", ready.Body);
            Assert.False(File.Exists(_audit.FirstLogPath));

            await held.DisposeAsync();
            Assert.True(await WaitUntilReadyAsync(health), "the gateway did not become ready");
            Assert.Equal(2, CheckedLineCount(_audit.FirstLogPath));
        }
        finally
        {
            await held.DisposeAsync();
        }
    }

    // T21: AUD-13, section 7.5 through the health port. Not ready, though live and with every issuer loaded, while the
    // owner record holds another gateway's (one on another host, where the lock may not reach); the writer's own tests
    // cover the 30 s wait. Ready at once when the record is gone, as after that gateway's clean stop.
    [Fact]
    public async Task NotReadyWhileTheOwnerRecordIsAnotherGateways()
    {
        var ownerPath = Path.Combine(_audit.Folder, AuditFolder.OwnerFileName);
        await File.WriteAllBytesAsync(
            ownerPath, AuditOwnerRecord.Format(Guid.NewGuid(), 42), TestContext.Current.CancellationToken);
        var idp = new FakeIdentityProvider("idp", _authority, _key);
        await using var host = await StartAsync(idp);
        var health = host.Ports[1];
        var registry = host.App.Services.GetRequiredService<IssuerRegistry>();
        var writer = host.App.Services.GetRequiredService<AuditWriter>();
        Assert.True(await WaitUntilAsync(() => registry.AllLoaded), "the issuer did not load");
        Assert.True(
            await WaitUntilAsync(() => writer.State.Status == AuditWriterStatus.WaitingForOwner),
            $"the writer is not waiting for the owner record: {writer.State.Status} {writer.State.Reason}");

        Assert.Equal(HttpStatusCode.OK, (await GetAsync(health, "/healthz/live")).Status);
        var ready = await GetAsync(health, "/healthz/ready");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.Status);
        Assert.Equal("""{"status":"not_ready"}""", ready.Body);
        Assert.False(File.Exists(_audit.FirstLogPath));

        File.Delete(ownerPath);
        Assert.True(await WaitUntilReadyAsync(health), $"the gateway did not become ready: {writer.State.Reason}");
        Assert.Equal(2, CheckedLineCount(_audit.FirstLogPath));
    }

    // T11: section 7.5 through the health port. An append refused because the audit queue is full makes the gateway not
    // ready; it is ready again on its own once a write has succeeded and the queue is below half full. The writer's
    // seams give it a queue of 2 and a log whose writes the test holds.
    [Fact]
    public async Task FullAuditQueueIsNotReadyUntilItDrains()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        ControlledStream? log = null;
        var idp = new FakeIdentityProvider("idp", _authority, _key);
        await using var host = await StartAsync(idp, services => services.AddSingleton(_ => new AuditWriter(new AuditWriterOptions
        {
            Folder = _audit.Folder,
            GatewayStart = new AuditGatewayStart("test", "test", "test", _policy.Sha256, allowHttpIssuers: false),
            QueueCapacity = 2,
            OpenLog = path => log = new ControlledStream(path),
        })));
        var health = host.Ports[1];
        var writer = host.App.Services.GetRequiredService<AuditWriter>();
        Assert.True(await WaitUntilReadyAsync(health), "the gateway did not become ready");

        Task<AuditAppendResult> Append() => writer.AppendAsync(new JsonObject { ["type"] = "test" }, cancellationToken).AsTask();

        log!.Hold();
        var writing = Append();
        await log.WriteWaiting.WaitAsync(_timeout, cancellationToken);
        Task<AuditAppendResult>[] queued = [Append(), Append()];

        // A full queue alone does not change readiness; the append it refuses does.
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(health, "/healthz/ready")).Status);
        Assert.Equal(AuditAppendResult.NotWritten(AuditAppendStatus.QueueFull), await Append());
        var notReady = await GetAsync(health, "/healthz/ready");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, notReady.Status);
        Assert.Equal("""{"status":"not_ready"}""", notReady.Body);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(health, "/healthz/live")).Status);

        log.Release();
        foreach (var pending in queued.Prepend(writing))
        {
            Assert.True((await pending.WaitAsync(_timeout, cancellationToken)).IsWritten);
        }

        Assert.True(await WaitUntilReadyAsync(health), $"the gateway did not become ready again: {writer.State.Reason}");
        Assert.True(writer.State.IsReady);
    }

    // T12: OPS-2, AUD-9 with the gateway's own writer and its 5 s checks. The open log file could still be written after
    // the folder becomes read-only, but the folder check fails: not ready, and appends fail. Once the folder is writable
    // the next retry recovers it and the gateway is ready again.
    [Fact]
    public async Task ReadOnlyAuditFolderIsNotReadyUntilItIsWritableAgain()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes");
        }
        else
        {
            await ReadOnlyAuditFolderCoreAsync();
        }
    }

    [UnsupportedOSPlatform("windows")]
    private async Task ReadOnlyAuditFolderCoreAsync()
    {
        var idp = new FakeIdentityProvider("idp", _authority, _key);
        await using var host = await StartAsync(idp);
        var health = host.Ports[1];
        var writer = host.App.Services.GetRequiredService<AuditWriter>();
        Assert.True(await WaitUntilReadyAsync(health), "the gateway did not become ready");

        var folder = new DirectoryInfo(_audit.Folder);
        try
        {
            folder.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserExecute;
            if (CanCreateFile(_audit.Folder))
            {
                Assert.Skip("This user can write to a read-only folder (root).");
            }

            Assert.True(
                await WaitUntilAsync(() => writer.State.Status == AuditWriterStatus.Faulted, _auditCheckTimeout),
                $"the writer did not notice the read-only folder: {writer.State.Status}");
            var notReady = await GetAsync(health, "/healthz/ready");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, notReady.Status);
            Assert.Equal("""{"status":"not_ready"}""", notReady.Body);
            Assert.Equal(HttpStatusCode.OK, (await GetAsync(health, "/healthz/live")).Status);
            Assert.Equal(
                AuditAppendResult.NotWritten(AuditAppendStatus.Failed),
                await writer.AppendAsync(new JsonObject { ["type"] = "test" }, TestContext.Current.CancellationToken));
        }
        finally
        {
            folder.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        }

        Assert.True(await WaitUntilReadyAsync(health, _auditCheckTimeout), $"the gateway did not become ready again: {writer.State.Reason}");
        Assert.Equal(2, CheckedLineCount(_audit.FirstLogPath));
    }

    private static bool CanCreateFile(string folder)
    {
        try
        {
            File.WriteAllText(Path.Combine(folder, "probe"), string.Empty);
            File.Delete(Path.Combine(folder, "probe"));
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Every line of the log is a valid entry (section 7.3).
    private static int CheckedLineCount(string path)
    {
        var lines = File.ReadAllLines(path);
        Assert.All(lines, line => Assert.Equal(AuditLineStatus.Ok, EntryHash.CheckLine(Encoding.UTF8.GetBytes(line), out _)));
        return lines.Length;
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? _timeout);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                return false;
            }

            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        return true;
    }

    // Ports[0] is the main port, Ports[1] the health port.
    private Task<LoopbackHost> StartAsync(FakeIdentityProvider idp, Action<IServiceCollection>? configureServices = null) =>
        LoopbackHost.StartAsync(
            2,
            ports =>
            {
                var settings = new GatewaySettings(
                    GatewaySettings.DefaultClockSkewSeconds,
                    allowHttpIssuers: false,
                    new IPEndPoint(IPAddress.Loopback, ports[0]),
                    new IPEndPoint(IPAddress.Loopback, ports[1]),
                    [],
                    _audit.Folder);
                IssuerDocumentRetrieverFactory retrievers = _ => idp;
                return GatewayHost.Build(_policy, settings, services =>
                {
                    services.AddSingleton(retrievers);
                    configureServices?.Invoke(services);
                });
            },
            TestContext.Current.CancellationToken);

    private static Uri Url(int port, string path) => new($"http://127.0.0.1:{port}{path}");

    private async Task<(HttpStatusCode Status, string Body, string? ContentType)> GetAsync(int port, string path)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var response = await _client.GetAsync(Url(port, path), cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        return (response.StatusCode, body, response.Content.Headers.ContentType?.ToString());
    }

    private async Task<bool> WaitUntilReadyAsync(int healthPort, TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? _timeout);
        while (DateTime.UtcNow < deadline)
        {
            if ((await GetAsync(healthPort, "/healthz/ready")).Status == HttpStatusCode.OK)
            {
                return true;
            }

            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        return false;
    }
}
