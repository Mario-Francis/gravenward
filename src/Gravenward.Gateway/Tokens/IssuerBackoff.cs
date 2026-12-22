namespace Gravenward.Gateway.Tokens;

/// <summary>OPS-6 retry delays: 1 s doubling to 30 s, with up to 20% jitter either way.</summary>
internal static class IssuerBackoff
{
    public static readonly TimeSpan Min = TimeSpan.FromMilliseconds(500);
    public static readonly TimeSpan Max = TimeSpan.FromSeconds(30);

    /// <param name="attempt">The failed attempt the delay follows, from 1.</param>
    public static TimeSpan Delay(int attempt, Random random)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(attempt, 1);
        ArgumentNullException.ThrowIfNull(random);

        var baseSeconds = attempt > 5 ? Max.TotalSeconds : Math.Min(Max.TotalSeconds, Math.Pow(2, attempt - 1));
        var jittered = baseSeconds * (0.8 + (0.4 * random.NextDouble()));
        return TimeSpan.FromSeconds(Math.Clamp(jittered, Min.TotalSeconds, Max.TotalSeconds));
    }
}
