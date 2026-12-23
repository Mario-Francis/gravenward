using System.Net;
using Gravenward.Core;
using Gravenward.Core.Policy;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Gateway.Tests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T11 through the real host: readiness waits for the audit lock (OPS-2, AUD-13), and gateway_start records the build,
// the policy hash and GRAVENWARD_ALLOW_HTTP_ISSUERS (AUD-5, OPS-5, IDN-12, deferred from T07).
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
            await using var second = await GatewayServer.StartAsync(_policy, null, cancellationToken, auditDirectory: audit.Folder);

            // The second runs and answers live, but is never ready while the first holds the lock.
            var deadline = DateTime.UtcNow + _secondStaysNotReady;
            while (DateTime.UtcNow < deadline)
            {
                Assert.Equal(HttpStatusCode.ServiceUnavailable, await StatusAsync(second, "/healthz/ready"));
                Assert.Equal(HttpStatusCode.OK, await StatusAsync(first, "/healthz/ready"));
                await Task.Delay(100, cancellationToken);
            }

            Assert.Equal(HttpStatusCode.OK, await StatusAsync(second, "/healthz/live"));
            Assert.Equal(2, ReadChain(audit.FirstLogPath).Count);

            await first.DisposeAsync();
            firstStopped = true;
            Assert.True(await WaitUntilReadyAsync(second), "the second gateway did not become ready");

            var entries = ReadChain(audit.FirstLogPath);
            Assert.Equal("chain_start,gateway_start,gateway_start", Types(entries));
        }
        finally
        {
            if (!firstStopped)
            {
                await first.DisposeAsync();
            }
        }
    }

    private async Task<HttpStatusCode> StatusAsync(GatewayServer gateway, string path)
    {
        using var response = await _client.GetAsync(new Uri(gateway.HealthAddress, path), TestContext.Current.CancellationToken);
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
