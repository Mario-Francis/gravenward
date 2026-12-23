using System.Net;
using System.Net.Sockets;
using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// The real gateway from <see cref="GatewayHost.Build"/> on two free loopback ports, with the test identity provider in
/// place of HTTP discovery and every request outcome recorded. Its audit entries are in <see cref="AuditDirectory"/>.
/// </summary>
internal sealed class GatewayServer : IAsyncDisposable
{
    private const int _startAttempts = 5;
    private static readonly TimeSpan _readyTimeout = TimeSpan.FromSeconds(15);

    private readonly WebApplication _app;
    private readonly TempAuditFolder? _ownAudit;

    private GatewayServer(
        WebApplication app,
        int mainPort,
        int healthPort,
        RecordingOutcomes outcomes,
        string auditDirectory,
        TempAuditFolder? ownAudit)
    {
        _app = app;
        MainPort = mainPort;
        HealthPort = healthPort;
        Outcomes = outcomes;
        AuditDirectory = auditDirectory;
        _ownAudit = ownAudit;
    }

    public int MainPort { get; }

    public int HealthPort { get; }

    public Uri Address => new($"http://127.0.0.1:{MainPort}/");

    public Uri HealthAddress => new($"http://127.0.0.1:{HealthPort}/");

    public IServiceProvider Services => _app.Services;

    public RecordingOutcomes Outcomes { get; }

    /// <summary>GRAVENWARD_AUDIT_DIR of this gateway.</summary>
    public string AuditDirectory { get; }

    /// <param name="waitUntilReady">Waits until every issuer has loaded once, so tokens validate at once.</param>
    /// <param name="waitForAudit">
    /// Waits until the audit writer is ready, so an allowed request is not refused with 503 <c>audit_unavailable</c>
    /// (AUD-9) while the writer is still starting.
    /// </param>
    /// <param name="auditDirectory">
    /// The audit folder; by default the server makes one of its own and deletes it when disposed.
    /// </param>
    public static async Task<GatewayServer> StartAsync(
        string policyYaml,
        TestIdentity? identity,
        CancellationToken cancellationToken,
        IReadOnlyList<IPNetwork>? trustedProxies = null,
        bool waitUntilReady = true,
        Action<IServiceCollection>? configureServices = null,
        string? auditDirectory = null,
        bool allowHttpIssuers = false,
        bool waitForAudit = true)
    {
        var policy = PolicyLoader.Parse(policyYaml, "integration-policy.yaml");
        for (var attempt = 1; ; attempt++)
        {
            // A start that fails on a port may already have written its start entries, so a folder of the server's own
            // is new for each attempt. A folder the caller gives is kept: its tests count entries from before the start.
            var ownAudit = auditDirectory is null ? new TempAuditFolder() : null;
            var audit = auditDirectory ?? ownAudit!.Folder;
            var (mainPort, healthPort) = FreeLoopbackPorts();
            var outcomes = new RecordingOutcomes();
            WebApplication app;
            try
            {
                var settings = new GatewaySettings(
                    GatewaySettings.DefaultClockSkewSeconds,
                    allowHttpIssuers,
                    new IPEndPoint(IPAddress.Loopback, mainPort),
                    new IPEndPoint(IPAddress.Loopback, healthPort),
                    trustedProxies ?? [],
                    audit);
                app = GatewayHost.Build(policy, settings, services =>
                {
                    if (identity is not null)
                    {
                        IssuerDocumentRetrieverFactory retrievers = _ => identity.Provider;
                        services.AddSingleton(retrievers);
                    }

                    services.AddSingleton<IRequestOutcomeSink>(outcomes);
                    configureServices?.Invoke(services);
                });
            }
            catch
            {
                ownAudit?.Dispose();
                throw;
            }

            try
            {
                await app.StartAsync(cancellationToken);
            }
            catch (IOException) when (attempt < _startAttempts)
            {
                // Another process took one of the ports between choosing and binding it.
                await app.DisposeAsync();
                ownAudit?.Dispose();
                continue;
            }
            catch
            {
                await app.DisposeAsync();
                ownAudit?.Dispose();
                throw;
            }

            var server = new GatewayServer(app, mainPort, healthPort, outcomes, audit, ownAudit);
            try
            {
                if (waitUntilReady)
                {
                    await server.WaitUntilIssuersLoadedAsync(cancellationToken);
                }

                if (waitForAudit)
                {
                    await server.WaitUntilAuditReadyAsync(cancellationToken);
                }
            }
            catch
            {
                await server.DisposeAsync();
                throw;
            }

            return server;
        }
    }

    public HttpClient CreateClient() =>
        new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }, disposeHandler: true)
        {
            BaseAddress = Address,
            Timeout = TimeSpan.FromSeconds(30),
        };

    public async Task WaitUntilIssuersLoadedAsync(CancellationToken cancellationToken)
    {
        var registry = Services.GetRequiredService<IssuerRegistry>();
        var deadline = DateTime.UtcNow + _readyTimeout;
        while (!registry.AllLoaded)
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException("The gateway's issuers did not load.");
            }

            await Task.Delay(20, cancellationToken);
        }
    }

    public async Task WaitUntilAuditReadyAsync(CancellationToken cancellationToken)
    {
        var writer = Services.GetRequiredService<AuditWriter>();
        var deadline = DateTime.UtcNow + _readyTimeout;
        while (!writer.State.IsReady)
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException($"The gateway's audit writer is not ready: {writer.State.Status} {writer.State.Reason}");
            }

            await Task.Delay(20, cancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _app.StopAsync(CancellationToken.None);
        await _app.DisposeAsync();
        _ownAudit?.Dispose();
    }

    // Bound together so the two differ; released just before the gateway binds them.
    internal static (int Main, int Health) FreeLoopbackPorts()
    {
        using var first = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var second = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        second.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return (((IPEndPoint)first.LocalEndPoint!).Port, ((IPEndPoint)second.LocalEndPoint!).Port);
    }
}
