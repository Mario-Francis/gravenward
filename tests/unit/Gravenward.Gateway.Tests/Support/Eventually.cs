namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// Waits for a condition that work on another thread makes true, such as a count that an export updates after the
/// flush that a test waited for has returned.
/// </summary>
internal static class Eventually
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan _poll = TimeSpan.FromMilliseconds(20);

    public static void True(Func<bool> condition, Func<string> message)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, message());
            Thread.Sleep(_poll);
        }
    }

    public static async Task TrueAsync(Func<bool> condition, Func<string> message)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, message());
            await Task.Delay(_poll, TestContext.Current.CancellationToken);
        }
    }
}
