using System.Net;
using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T11 through the real host: readiness waits for the audit lock (OPS-2, AUD-13, section 7.5), held by another host in
// this process or by another process, and gateway_start records the build, the policy hash and
// GRAVENWARD_ALLOW_HTTP_ISSUERS (AUD-5, OPS-5, IDN-12, deferred from T07). T13: a host that stops writes gateway_stop
// last (OPS-3).
public sealed class AuditStartupTests : IDisposable
{
    private const string _policy = """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://127.0.0.1:9
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
        """;

    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan _secondStaysNotReady = TimeSpan.FromSeconds(3);

    private readonly HttpClient _client = new(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(10) };

    public void Dispose()
    {
        _client.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GatewayStartRecordsTheBuildThePolicyAndHttpIssuers(bool allowHttpIssuers)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = await GatewayServer.StartAsync(_policy, null, cancellationToken, allowHttpIssuers: allowHttpIssuers);
        Assert.True(await WaitUntilReadyAsync(gateway), "the gateway did not become ready");

        var entries = ReadChain(Path.Combine(gateway.AuditDirectory, "audit-000001.jsonl"));

        Assert.Equal("chain_start,gateway_start", Types(entries));
        var gatewayStart = entries[1];
        Assert.Equal(BuildInfo.Version, Text(gatewayStart, "version"));
        Assert.Equal(BuildInfo.Commit, Text(gatewayStart, "commit"));
        Assert.Equal(BuildInfo.BuildDate, Text(gatewayStart, "build_date"));
        Assert.Equal(PolicyLoader.Parse(_policy, "any-name.yaml").Sha256, Text(gatewayStart, "policy_hash"));
        if (allowHttpIssuers)
        {
            Assert.True(gatewayStart["allow_http_issuers"]!.GetValue<bool>());
        }
        else
        {
            Assert.False(gatewayStart.ContainsKey("allow_http_issuers"));
        }
    }

    [Fact]
    public async Task SecondGatewayOnTheSameFolderIsNotReadyUntilTheFirstStops()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var audit = new TempAuditFolder();
        var first = await GatewayServer.StartAsync(_policy, null, cancellationToken, auditDirectory: audit.Folder);
        var firstStopped = false;
        try
        {
            Assert.True(await WaitUntilReadyAsync(first), "the first gateway did not become ready");

            // A start of the first that was tried again on other ports may have written more than one gateway_start.
            var started = ReadChain(audit.FirstLogPath);
            Assert.Equal("gateway_start", Text(started[^1], "type"));
            await using var second = await GatewayServer.StartAsync(_policy, null, cancellationToken, auditDirectory: audit.Folder, waitForAudit: false);

            // The second runs and answers live, but is never ready while the first holds the lock.
            var deadline = DateTime.UtcNow + _secondStaysNotReady;
            while (DateTime.UtcNow < deadline)
            {
                Assert.Equal(HttpStatusCode.ServiceUnavailable, await StatusAsync(second, "/healthz/ready"));
                Assert.Equal(HttpStatusCode.OK, await StatusAsync(first, "/healthz/ready"));
                await Task.Delay(100, cancellationToken);
            }

            Assert.Equal(HttpStatusCode.OK, await StatusAsync(second, "/healthz/live"));
            Assert.Equal(started.Count, ReadChain(audit.FirstLogPath).Count);

            await first.DisposeAsync();
            firstStopped = true;
            Assert.True(await WaitUntilReadyAsync(second), "the second gateway did not become ready");

            // The first wrote gateway_stop as it stopped (OPS-3), and the second one gateway_start, continuing the chain.
            var entries = ReadChain(audit.FirstLogPath);
            Assert.Equal("chain_start", Text(entries[0], "type"));
            Assert.Equal(started.Count + 2, entries.Count);
            Assert.Equal("gateway_stop", Text(entries[^2], "type"));
            Assert.Equal(Text(started[^1], "hash"), Text(entries[^2], "prev_hash"));
            Assert.Equal("gateway_start", Text(entries[^1], "type"));
        }
        finally
        {
            if (!firstStopped)
            {
                await first.DisposeAsync();
            }
        }
    }

    // Section 7.5: the lock is held by another operating-system process, the built gateway run with dotnet. Killed, it
    // has no chance to release the lock itself: the operating system does.
    [Fact]
    public async Task LockHeldByAnotherProcessKeepsTheGatewayNotReadyUntilThatProcessDies()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var audit = new TempAuditFolder();
        await using var other = await GatewayProcess.StartReadyAsync(_policy, audit.Folder, cancellationToken);
        var started = ReadChain(audit.FirstLogPath);
        Assert.Equal("gateway_start", Text(started[^1], "type"));

        await using var gateway = await GatewayServer.StartAsync(_policy, null, cancellationToken, auditDirectory: audit.Folder, waitForAudit: false);
        var writer = gateway.Services.GetRequiredService<AuditWriter>();
        var deadline = DateTime.UtcNow + _timeout;
        while (writer.State.Status != AuditWriterStatus.WaitingForLock)
        {
            Assert.True(DateTime.UtcNow < deadline, $"the writer is {writer.State.Status}, not waiting for the lock: {writer.State.Reason}");
            await Task.Delay(20, cancellationToken);
        }

        deadline = DateTime.UtcNow + _secondStaysNotReady;
        while (DateTime.UtcNow < deadline)
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await StatusAsync(gateway.HealthAddress, "/healthz/ready"));
            Assert.Equal(HttpStatusCode.OK, await StatusAsync(other.HealthAddress, "/healthz/ready"));
            await Task.Delay(100, cancellationToken);
        }

        Assert.False(other.HasExited, other.Output);
        Assert.Equal(AuditWriterStatus.WaitingForLock, writer.State.Status);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(gateway.HealthAddress, "/healthz/live"));
        Assert.Equal(started.Count, ReadChain(audit.FirstLogPath).Count);

        await other.KillAsync(cancellationToken);

        // The killed process also left its owner record (section 7.5), which would keep the gateway not ready until it
        // has not changed for 30 s; the writer's own tests and the SMB job cover that wait. As an operator may once the
        // process that wrote it is known to be gone, the test removes it, and the gateway goes on at once.
        File.Delete(Path.Combine(audit.Folder, AuditFolder.OwnerFileName));
        Assert.True(await WaitUntilReadyAsync(gateway), $"the gateway did not become ready: {writer.State.Status} {writer.State.Reason}");

        // It continued the other process's chain: same instance, next seq, linked to its last entry. (ReadChain checks
        // seq and links over the whole file.)
        var entries = ReadChain(audit.FirstLogPath);
        Assert.Equal(started.Count + 1, entries.Count);
        var resumed = entries[^1];
        Assert.Equal("gateway_start", Text(resumed, "type"));
        Assert.Equal(Text(started[^1], "hash"), Text(resumed, "prev_hash"));
        Assert.Equal(Number(started[^1], "seq") + 1, Number(resumed, "seq"));
        Assert.Equal(Text(started[0], "instance_id"), Text(resumed, "instance_id"));
    }

    private Task<HttpStatusCode> StatusAsync(GatewayServer gateway, string path) => StatusAsync(gateway.HealthAddress, path);

    private async Task<HttpStatusCode> StatusAsync(Uri healthAddress, string path)
    {
        using var response = await _client.GetAsync(new Uri(healthAddress, path), TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private async Task<bool> WaitUntilReadyAsync(GatewayServer gateway)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (await StatusAsync(gateway, "/healthz/ready") == HttpStatusCode.OK)
            {
                return true;
            }

            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        return false;
    }
}
