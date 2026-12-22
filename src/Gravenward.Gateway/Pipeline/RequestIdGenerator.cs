using System.Security.Cryptography;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// RTE-10 request IDs: ULIDs, a 48-bit millisecond timestamp and 80 random bits in 26 Crockford base32 characters, so IDs
/// sort by time to the millisecond. Not monotonic within a millisecond.
/// </summary>
internal sealed class RequestIdGenerator
{
    public const string HeaderName = "X-Request-Id";
    public const int Length = 26;

    private const string _alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const long _maxTimestamp = (1L << 48) - 1;
    private const int _randomBytes = 10;

    private readonly TimeProvider _timeProvider;

    public RequestIdGenerator(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
    }

    public string Next()
    {
        Span<byte> random = stackalloc byte[_randomBytes];
        RandomNumberGenerator.Fill(random);
        return Format(_timeProvider.GetUtcNow().ToUnixTimeMilliseconds(), random);
    }

    internal static string Format(long timestampMilliseconds, ReadOnlySpan<byte> random)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(timestampMilliseconds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(timestampMilliseconds, _maxTimestamp);
        if (random.Length != _randomBytes)
        {
            throw new ArgumentException("A ULID has exactly 80 random bits.", nameof(random));
        }

        Span<char> chars = stackalloc char[Length];

        // 10 characters hold 50 bits; the top 2 are always 0.
        var time = timestampMilliseconds;
        for (var i = 9; i >= 0; i--)
        {
            chars[i] = _alphabet[(int)(time & 31)];
            time >>= 5;
        }

        // Two 40-bit halves, 8 characters each.
        EncodeFortyBits(random[..5], chars[10..18]);
        EncodeFortyBits(random[5..], chars[18..]);
        return new string(chars);
    }

    private static void EncodeFortyBits(ReadOnlySpan<byte> bytes, Span<char> chars)
    {
        long bits = 0;
        foreach (var b in bytes)
        {
            bits = (bits << 8) | b;
        }

        for (var i = 7; i >= 0; i--)
        {
            chars[i] = _alphabet[(int)(bits & 31)];
            bits >>= 5;
        }
    }
}
