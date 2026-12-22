using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-10 request IDs are ULIDs.
public sealed class RequestIdGeneratorTests
{
    private const string _crockford = @"\A[0-9A-HJKMNP-TV-Z]{26}\z";

    private static readonly byte[] _oneToTen = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    private static readonly byte[] _allOnes = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    private static readonly byte[] _allZeros = new byte[10];

    [Fact]
    public void IdIs26CrockfordCharacters()
    {
        var id = new RequestIdGenerator(new FakeTime()).Next();

        Assert.Equal(RequestIdGenerator.Length, id.Length);
        Assert.Matches(_crockford, id);
    }

    [Fact]
    public void KnownValuesEncodeTimeThenRandomness()
    {
        Assert.Equal("0000000000" + "0000000000000000", RequestIdGenerator.Format(0, _allZeros));
        Assert.Equal("7ZZZZZZZZZ" + "ZZZZZZZZZZZZZZZZ", RequestIdGenerator.Format((1L << 48) - 1, _allOnes));
        Assert.Equal("01ARYZ6S41" + "041061050R3GG28A", RequestIdGenerator.Format(1469918176385, _oneToTen));
    }

    [Fact]
    public void TimestampOutsideFortyEightBitsIsRefused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => RequestIdGenerator.Format(-1, _allZeros));
        Assert.Throws<ArgumentOutOfRangeException>(() => RequestIdGenerator.Format(1L << 48, _allZeros));
        Assert.Throws<ArgumentException>(() => RequestIdGenerator.Format(0, _allZeros.AsSpan(1)));
    }

    [Fact]
    public void TimestampComesFromTheTimeProvider()
    {
        var time = new FakeTime();
        var id = new RequestIdGenerator(time).Next();

        Assert.Equal(RequestIdGenerator.Format(time.Now.ToUnixTimeMilliseconds(), _allZeros)[..10], id[..10]);
    }

    [Fact]
    public void TimestampPrefixSortsWithTime()
    {
        var time = new FakeTime();
        var generator = new RequestIdGenerator(time);
        var ids = new List<string>();
        foreach (var step in new[] { 0, 1, 1, 999, 60_000, 86_400_000 })
        {
            time.Now = time.Now.AddMilliseconds(step);
            ids.Add(generator.Next());
        }

        for (var i = 1; i < ids.Count; i++)
        {
            var earlier = ids[i - 1][..10];
            var later = ids[i][..10];
            Assert.True(string.CompareOrdinal(earlier, later) < 0, $"{earlier} should sort before {later}");
        }
    }

    [Fact]
    public void TenThousandIdsInTheSameMillisecondAreUnique()
    {
        var generator = new RequestIdGenerator(new FakeTime());
        var ids = new HashSet<string>(StringComparer.Ordinal);

        for (var i = 0; i < 10_000; i++)
        {
            Assert.True(ids.Add(generator.Next()));
        }
    }
}
