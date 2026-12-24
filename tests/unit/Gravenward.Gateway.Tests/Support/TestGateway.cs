using System.Diagnostics.Metrics;
using System.Text;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using TestLog = Gravenward.Audit.Tests.Support.TestLog;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// The token parts of the gateway wired as in DI, over in-memory identity providers, with a fake clock and a loader that
/// retries without real waits.
/// </summary>
internal sealed class TestGateway : IAsyncDisposable
{
    private readonly Meter _meter = new(IssuerKeyMetrics.MeterName);
    private readonly Dictionary<string, FakeIdentityProvider> _providers = new(StringComparer.Ordinal);
    private readonly List<int> _retryAttempts = [];

    public TestGateway(params FakeIdentityProvider[] providers)
        : this(GatewaySettings.DefaultClockSkewSeconds, providers)
    {
    }

    public TestGateway(int clockSkewSeconds, params FakeIdentityProvider[] providers)
    {
        foreach (var provider in providers)
        {
            _providers.Add(provider.Name, provider);
        }

        Policy = PolicyLoader.Parse(PolicyYaml(providers), "test-policy.yaml");
        Settings = new GatewaySettings(clockSkewSeconds, allowHttpIssuers: false);
        Registry = new IssuerRegistry(Policy, Settings, issuer => _providers[issuer.Name], new IssuerKeyMetrics(_meter));
        Validator = new BearerTokenValidator(Registry, Settings, Time);
        Loader = new IssuerKeyLoader(Registry, Lifetime, WaitBeforeRetryAsync, Error, code => ExitCode = code);
    }

    public GatewayPolicy Policy { get; }

    public GatewaySettings Settings { get; }

    public FakeTime Time { get; } = new();

    public FakeLifetime Lifetime { get; } = new();

    /// <summary>The operating log of the loader.</summary>
    public TestLog Error { get; } = new();

    public int? ExitCode { get; private set; }

    public IssuerRegistry Registry { get; }

    public BearerTokenValidator Validator { get; }

    public IssuerKeyLoader Loader { get; }

    /// <summary>Only meters of this gateway, so tests running in parallel do not see each other's measurements.</summary>
    public Meter Meter => _meter;

    public IReadOnlyList<int> RetryAttempts
    {
        get
        {
            lock (_retryAttempts)
            {
                return [.. _retryAttempts];
            }
        }
    }

    public IssuerState State(string name) => Registry.Get(name);

    /// <summary>One load attempt per issuer, in file order.</summary>
    public async Task LoadAllAsync()
    {
        foreach (var issuer in Registry.Issuers)
        {
            await Loader.TryLoadOnceAsync(issuer, TestContext.Current.CancellationToken);
        }
    }

    public Task<TokenCheck> ValidateAsync(string token) => ValidateHeadersAsync("Bearer " + token);

    public Task<TokenCheck> ValidateHeadersAsync(params string[] authorization)
    {
        var context = new DefaultHttpContext();
        if (authorization.Length > 0)
        {
            context.Request.Headers.Authorization = new StringValues(authorization);
        }

        return Validator.ValidateAsync(context.Request, TestContext.Current.CancellationToken);
    }

    public Task<TokenCheck> ValidateRequestAsync(HttpRequest request) =>
        Validator.ValidateAsync(request, TestContext.Current.CancellationToken);

    public async ValueTask DisposeAsync()
    {
        await Loader.StopAsync(CancellationToken.None);
        Loader.Dispose();
        _meter.Dispose();
        Error.Dispose();
        GC.SuppressFinalize(this);
    }

    private static string PolicyYaml(FakeIdentityProvider[] providers)
    {
        var yaml = new StringBuilder("version: 1\n");
        var first = true;
        foreach (var provider in providers)
        {
            if (first)
            {
                yaml.Append("issuers:\n");
                first = false;
            }

            yaml.Append("  - name: ").Append(provider.Name).Append('\n');
            yaml.Append("    authority: ").Append(provider.Authority).Append('\n');
            yaml.Append("    audiences: [").Append(TestTokens.Audience).Append("]\n");
            if (provider.ClaimsYaml is { } claims)
            {
                yaml.Append("    claims: ").Append(claims).Append('\n');
            }
        }

        yaml.Append("""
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

            """);
        return yaml.ToString();
    }

    private Task WaitBeforeRetryAsync(int attempt, CancellationToken cancellationToken)
    {
        lock (_retryAttempts)
        {
            _retryAttempts.Add(attempt);
        }

        return Task.Delay(TimeSpan.FromMilliseconds(5), cancellationToken);
    }
}
