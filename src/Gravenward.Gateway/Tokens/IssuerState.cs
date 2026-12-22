using Gravenward.Core.Policy;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.Gateway.Tokens;

/// <summary>One configured issuer: its key cache (IDN-2), its JwtBearer scheme (IDN-5) and its load state (OPS-6).</summary>
internal sealed class IssuerState
{
    public const string SchemePrefix = "issuer:";

    private static readonly TimeSpan _refreshWait = TimeSpan.FromSeconds(5);

    private readonly Lock _gate = new();
    private readonly IssuerKeyMetrics _metrics;
    private readonly TaskCompletionSource _loaded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TaskCompletionSource<OpenIdConnectConfiguration?> _nextRetrieval = NewRetrievalWaiter();
    private int _retrievalsInFlight;
    private DateTimeOffset? _lastRefreshRequest;
    private long _refreshFailures;
    private volatile string? _discoveryIssuer;

    public IssuerState(IssuerPolicy policy, IDocumentRetriever documentRetriever, TimeSpan clockSkew, IssuerKeyMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(documentRetriever);
        ArgumentNullException.ThrowIfNull(metrics);

        Policy = policy;
        _metrics = metrics;
        MetadataAddress = policy.Authority.AbsoluteUri.TrimEnd('/') + "/.well-known/openid-configuration";

        // Library defaults for AutomaticRefreshInterval and RefreshInterval (IDN-2).
        ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            MetadataAddress, new IssuerConfigurationRetriever(this), documentRetriever);

        ValidationParameters = new TokenValidationParameters
        {
            ValidAudiences = policy.Audiences,
            ValidAlgorithms = TokenAlgorithms.Allowed,
            RequireSignedTokens = true,
            TryAllIssuerSigningKeys = true,
            ClockSkew = clockSkew,
        };
    }

    public IssuerPolicy Policy { get; }

    public string Name => Policy.Name;

    public string SchemeName => SchemePrefix + Policy.Name;

    public string MetadataAddress { get; }

    public ConfigurationManager<OpenIdConnectConfiguration> ConfigurationManager { get; }

    /// <summary>A template: callers clone it before changing anything.</summary>
    public TokenValidationParameters ValidationParameters { get; }

    /// <summary>Once true, stays true (OPS-6).</summary>
    public bool IsLoaded => _discoveryIssuer is not null;

    /// <summary>The discovery document's <c>issuer</c> value from the first load, which tokens are matched against (IDN-11).</summary>
    public string? DiscoveryIssuer => _discoveryIssuer;

    public Task WhenLoaded => _loaded.Task;

    /// <summary>Failed refreshes after the first load.</summary>
    public long RefreshFailures => Interlocked.Read(ref _refreshFailures);

    /// <summary>
    /// Asks for a key refresh (IDN-2, rate-limited by the library) and waits briefly for its result. Null when no refresh
    /// ran, it failed, or it took too long.
    /// </summary>
    public async Task<OpenIdConnectConfiguration?> RefreshAsync(CancellationToken cancellationToken)
    {
        Task<OpenIdConnectConfiguration?> next;
        bool wait;
        lock (_gate)
        {
            next = _nextRetrieval.Task;

            // RequestRefresh does not say whether it started a refresh, so its rate limit is mirrored here: like the
            // library, a request counts only when no retrieval is running. The library reads the system clock for it.
            var now = TimeProvider.System.GetUtcNow();
            var accepted = _retrievalsInFlight == 0
                && (_lastRefreshRequest is not { } last || now >= last + ConfigurationManager.RefreshInterval);
            if (accepted)
            {
                _lastRefreshRequest = now;
            }

            wait = accepted || _retrievalsInFlight > 0;
        }

        ConfigurationManager.RequestRefresh();
        if (!wait)
        {
            return null;
        }

        try
        {
            return await next.WaitAsync(_refreshWait, cancellationToken);
        }
        catch (TimeoutException)
        {
            return null;
        }
    }

    internal void MarkLoaded(string discoveryIssuer)
    {
        _discoveryIssuer = discoveryIssuer;
        _loaded.TrySetResult();
    }

    internal void OnRetrievalStarted()
    {
        lock (_gate)
        {
            _retrievalsInFlight++;
        }
    }

    internal void OnRetrievalEnded(OpenIdConnectConfiguration? configuration)
    {
        TaskCompletionSource<OpenIdConnectConfiguration?> finished;
        lock (_gate)
        {
            _retrievalsInFlight--;
            finished = _nextRetrieval;
            _nextRetrieval = NewRetrievalWaiter();
        }

        // OPS-6: failures before the first load are expected while the issuer is down and are not a refresh failure.
        if (configuration is null && IsLoaded)
        {
            Interlocked.Increment(ref _refreshFailures);
            _metrics.RecordRefreshFailure(Name);
        }

        finished.TrySetResult(configuration);
    }

    private static TaskCompletionSource<OpenIdConnectConfiguration?> NewRetrievalWaiter() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);
}
