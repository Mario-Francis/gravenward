using System.Net;
using System.Net.Sockets;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// The real gateway from <see cref="GatewayHost.Build"/> on two free loopback ports, with the test identity provider in
/// place of HTTP discovery and every request outcome recorded.
/// </summary>
internal sealed class GatewayServer : IAsyncDisposable
{
    private const int _startAttempts = 5;
    private static readonly TimeSpan _readyTimeout = TimeSpan.FromSeconds(15);

    private readonly WebApplication _app;

    private GatewayServer(WebApplication app, int mainPort, int healthPort, RecordingOutcomes outcomes)
    {
        _app = app;
        MainPort = mainPort;
        HealthPort = healthPort;
        Outcomes = outcomes;
    }

    public int MainPort { get; }

    public int HealthPort { get; }

    public Uri Address => new($"http://127.0.0.1:{MainPort}/");

    public Uri HealthAddress => new($"http://127.0.0.1:{HealthPort}/");

    public IServiceProvider Services => _app.Services;

    public RecordingOutcomes Outcomes { get; }

    /// <param name="waitUntilReady">Waits until every issuer has loaded once, so tokens validate at once.</param>
    public static async Task<GatewayServer> StartAsync(
        string policyYaml,
        TestIdentity? identity,
        CancellationToken cancellationToken,
        IReadOnlyList<IPNetwork>? trustedProxies = null,
        bool waitUntilReady = true,
        Action<IServiceCollection>? configureServices = null)
    {
        var policy = PolicyLoader.Parse(policyYaml, "integration-policy.yaml");
        for (var attempt = 1; ; attempt++)
        {
            var (mainPort, healthPort) = FreeLoopbackPorts();
            var settings = new GatewaySettings(
                GatewaySettings.DefaultClockSkewSeconds,
                allowHttpIssuers: false,
                new IPEndPoint(IPAddress.Loopback, mainPort),
                new IPEndPoint(IPAddress.Loopback, healthPort),
                trustedProxies ?? []);
            var outcomes = new RecordingOutcomes();
            var app = GatewayHost.Build(policy, settings, services =>
            {
                if (identity is not null)
                {
                    IssuerDocumentRetrieverFactory retrievers = _ => identity.Provider;
                    services.AddSingleton(retrievers);
                }

                services.AddSingleton<IRequestOutcomeSink>(outcomes);
                configureServices?.Invoke(services);
            });

            try
            {
                await app.StartAsync(cancellationToken);
            }
            catch (IOException) when (attempt < _startAttempts)
            {
                // Another process took one of the ports between choosing and binding it.
                await app.DisposeAsync();
                continue;
            }
            catch
            {
                await app.DisposeAsync();
                throw;
            }

            var server = new GatewayServer(app, mainPort, healthPort, outcomes);
            if (waitUntilReady)
            {
                await server.WaitUntilIssuersLoadedAsync(cancellationToken);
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

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _app.StopAsync(CancellationToken.None);
        await _app.DisposeAsync();
    }

    // Bound together so the two differ; released just before the gateway binds them.
    private static (int Main, int Health) FreeLoopbackPorts()
    {
        using var first = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var second = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        second.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return (((IPEndPoint)first.LocalEndPoint!).Port, ((IPEndPoint)second.LocalEndPoint!).Port);
    }
}
