using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Gravenward.Gateway.Tokens;

/// <summary>
/// Loads every issuer's discovery document and keys at startup without holding startup up (IDN-2, OPS-6). Each issuer
/// retries on its own until it loads once; later refreshes are the key cache's own.
/// </summary>
internal sealed partial class IssuerKeyLoader : IHostedService, IDisposable
{
    private readonly IssuerRegistry _registry;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly Func<int, CancellationToken, Task> _waitBeforeRetry;
    private readonly ILogger _logger;
    private readonly Action<int> _setExitCode;
    private readonly CancellationTokenSource _stopping = new();
    private Task _loading = Task.CompletedTask;

    public IssuerKeyLoader(
        IssuerRegistry registry,
        IHostApplicationLifetime lifetime,
        TimeProvider timeProvider,
        ILogger<IssuerKeyLoader> logger)
        : this(
            registry,
            lifetime,
            (attempt, cancellationToken) => Task.Delay(IssuerBackoff.Delay(attempt, Random.Shared), timeProvider, cancellationToken),
            logger,
            static code => Environment.ExitCode = code)
    {
    }

    /// <param name="waitBeforeRetry">Called with the number of the attempt that failed.</param>
    internal IssuerKeyLoader(
        IssuerRegistry registry,
        IHostApplicationLifetime lifetime,
        Func<int, CancellationToken, Task> waitBeforeRetry,
        ILogger logger,
        Action<int> setExitCode)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(lifetime);
        ArgumentNullException.ThrowIfNull(waitBeforeRetry);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(setExitCode);
        _registry = registry;
        _lifetime = lifetime;
        _waitBeforeRetry = waitBeforeRetry;
        _logger = logger;
        _setExitCode = setExitCode;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var stopping = _stopping.Token;
        var loads = new Task[_registry.Issuers.Count];
        for (var i = 0; i < loads.Length; i++)
        {
            var issuer = _registry.Issuers[i];
            loads[i] = Task.Run(() => LoadAsync(issuer, stopping), CancellationToken.None);
        }

        _loading = Task.WhenAll(loads);
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await _stopping.CancelAsync();
        try
        {
            await _loading.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Loads still retrying when the gateway stops end here.
        }
    }

    public void Dispose()
    {
        _stopping.Dispose();
        GC.SuppressFinalize(this);
    }

    internal async Task LoadAsync(IssuerState issuer, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            if (await TryLoadOnceAsync(issuer, cancellationToken) != IssuerLoadResult.Failed)
            {
                return;
            }

            await _waitBeforeRetry(attempt, cancellationToken);
        }
    }

    internal async Task<IssuerLoadResult> TryLoadOnceAsync(IssuerState issuer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(issuer);

        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await issuer.ConfigurationManager.GetConfigurationAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return IssuerLoadResult.Failed;
        }

        if (_registry.TryMarkLoaded(issuer, configuration.Issuer) is not { } conflict)
        {
            return IssuerLoadResult.Loaded;
        }

        LogIssuerConflict(_logger, conflict);
        _setExitCode(1);
        _lifetime.StopApplication();
        return IssuerLoadResult.Conflict;
    }

    // IDN-11: two issuers that cannot be told apart stop the gateway.
    [LoggerMessage(EventId = 1, EventName = "issuer_conflict", Level = LogLevel.Critical, Message = "{Problem}")]
    private static partial void LogIssuerConflict(ILogger logger, string problem);
}
