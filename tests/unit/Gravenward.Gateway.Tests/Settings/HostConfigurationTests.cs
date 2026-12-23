using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.Tests.Settings;

[CollectionDefinition(nameof(ProcessEnvironment), DisableParallelization = true)]
public sealed class ProcessEnvironment
{
}

// T08: OPS-1, settings come from GatewaySettings only. ASP.NET Core reads every environment variable into its own
// configuration, so this sets real ones; they are process-wide, so the class runs alone.
[Collection(nameof(ProcessEnvironment))]
public sealed class HostConfigurationTests
{
    private const string _secretQueryValue = "q-secret-7d1f3a";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend.invalid:8080
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
        """,
        "test-policy.yaml");

    [Fact]
    public async Task FrameworkSettingsFromTheEnvironmentAreIgnored()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var logs = new CapturingLoggerProvider();
        using var audit = new TempAuditFolder();
        using var environment = new EnvironmentVariables();

        // Ports[0] main, Ports[1] health, Ports[2] the endpoint only the environment asks for.
        await using var host = await LoopbackHost.StartAsync(
            3,
            ports =>
            {
                environment.Set("Kestrel__Endpoints__Extra__Url", $"http://127.0.0.1:{ports[2]}");
                environment.Set("Logging__LogLevel__Default", "Trace");
                environment.Set("Logging__LogLevel__Microsoft.AspNetCore.Hosting.Diagnostics", "Information");
                var settings = new GatewaySettings(
                    GatewaySettings.DefaultClockSkewSeconds,
                    allowHttpIssuers: false,
                    new IPEndPoint(IPAddress.Loopback, ports[0]),
                    new IPEndPoint(IPAddress.Loopback, ports[1]),
                    [],
                    audit.Folder);
                return GatewayHost.Build(_policy, settings, services => services.AddSingleton<ILoggerProvider>(logs));
            },
            cancellationToken);
        var (main, health, extra) = (host.Ports[0], host.Ports[1], host.Ports[2]);

        Assert.Null(host.App.Configuration["Kestrel:Endpoints:Extra:Url"]);
        Assert.Null(host.App.Configuration["Logging:LogLevel:Default"]);

        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(10) };
        using var onMain = await client.GetAsync(new Uri($"http://127.0.0.1:{main}/nowhere?token={_secretQueryValue}"), cancellationToken);
        using var onHealth = await client.GetAsync(new Uri($"http://127.0.0.1:{health}/healthz/live?token={_secretQueryValue}"), cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, onMain.StatusCode);
        Assert.Equal(HttpStatusCode.OK, onHealth.StatusCode);

        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var refused = await Assert.ThrowsAsync<SocketException>(
            async () => await probe.ConnectAsync(new IPEndPoint(IPAddress.Loopback, extra), cancellationToken));
        Assert.Equal(SocketError.ConnectionRefused, refused.SocketErrorCode);

        // The test provider is in place: the host's own start-up lines reached it.
        var entries = logs.Entries;
        Assert.Contains(entries, entry => entry.Category == "Microsoft.Hosting.Lifetime");
        Assert.DoesNotContain(entries, entry => entry.Message.Contains(_secretQueryValue, StringComparison.Ordinal));
        Assert.DoesNotContain(entries, entry => entry.Category.StartsWith("Microsoft.AspNetCore.Hosting", StringComparison.Ordinal));
        Assert.DoesNotContain(entries, entry => entry.Message.Contains($":{extra}", StringComparison.Ordinal));
    }

    private sealed record LogEntry(string Category, string Message);

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        private readonly ConcurrentQueue<LogEntry> _entries = new();

        public IReadOnlyList<LogEntry> Entries => [.. _entries];

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, _entries);

        public void Dispose() => GC.SuppressFinalize(this);
    }

    private sealed class CapturingLogger(string category, ConcurrentQueue<LogEntry> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            ArgumentNullException.ThrowIfNull(formatter);
            entries.Enqueue(new LogEntry(category, formatter(state, exception) + " " + exception));
        }
    }

    // Sets process environment variables and puts back the values they had.
    private sealed class EnvironmentVariables : IDisposable
    {
        private readonly Dictionary<string, string?> _original = new(StringComparer.Ordinal);

        public void Set(string name, string value)
        {
            _original.TryAdd(name, Environment.GetEnvironmentVariable(name));
            Environment.SetEnvironmentVariable(name, value);
        }

        public void Dispose()
        {
            foreach (var (name, value) in _original)
            {
                Environment.SetEnvironmentVariable(name, value);
            }

            GC.SuppressFinalize(this);
        }
    }
}
