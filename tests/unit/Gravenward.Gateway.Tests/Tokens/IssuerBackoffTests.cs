using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: OPS-6 backoff, 1 s doubling to 30 s, with jitter.
public sealed class IssuerBackoffTests
{
    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 2)]
    [InlineData(3, 4)]
    [InlineData(4, 8)]
    [InlineData(5, 16)]
    [InlineData(6, 30)]
    [InlineData(7, 30)]
    [InlineData(100, 30)]
    [InlineData(int.MaxValue, 30)]
    public void DelayDoublesUpTo30Seconds(int attempt, int expectedSeconds)
    {
        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), IssuerBackoff.Delay(attempt, new FixedRandom(0.5)));
    }

    [Theory]
    [InlineData(1, 0.8, 1.2)]
    [InlineData(2, 1.6, 2.4)]
    [InlineData(3, 3.2, 4.8)]
    [InlineData(4, 6.4, 9.6)]
    [InlineData(5, 12.8, 19.2)]
    [InlineData(6, 24, 30)]
    [InlineData(7, 24, 30)]
    public void JitterStaysWithin20PercentAndNeverAbove30Seconds(int attempt, double lowSeconds, double highSeconds)
    {
        var lowest = IssuerBackoff.Delay(attempt, new FixedRandom(0));
        var highest = IssuerBackoff.Delay(attempt, new FixedRandom(0.999999));

        Assert.Equal(lowSeconds, lowest.TotalSeconds, 3);
        Assert.Equal(highSeconds, highest.TotalSeconds, 3);
    }

    [Fact]
    public void RandomDelaysStayInBounds()
    {
        var random = new Random(1234);
        for (var attempt = 1; attempt <= 12; attempt++)
        {
            for (var i = 0; i < 200; i++)
            {
                var delay = IssuerBackoff.Delay(attempt, random);
                Assert.InRange(delay, IssuerBackoff.Min, IssuerBackoff.Max);
            }
        }
    }

    [Fact]
    public void AttemptsStartAt1()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => IssuerBackoff.Delay(0, new FixedRandom(0.5)));
    }
}
