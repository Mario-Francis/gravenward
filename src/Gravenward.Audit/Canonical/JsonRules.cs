using System.Buffers.Text;

namespace Gravenward.Audit.Canonical;

// The limits on input that keep canonical form simple (section 7.3, docs/audit-format.md "Allowed input").
internal static class JsonRules
{
    // 2^53 - 1: every integer up to here is exact as an IEEE double, so any verifier reads the same value.
    public const long MaxInteger = 9_007_199_254_740_991;

    // The same limit as JsonDocumentOptions.MaxDepth: the 65th nested array or object is refused.
    public const int MaxDepth = 64;

    // raw is a JSON number token, already checked against the JSON grammar by System.Text.Json.
    public static CanonicalJsonError CheckInteger(ReadOnlySpan<byte> raw, out long value)
    {
        value = 0;
        if (raw.Contains((byte)'.'))
        {
            return CanonicalJsonError.Fraction;
        }

        if (raw.IndexOfAny((byte)'e', (byte)'E') >= 0)
        {
            return CanonicalJsonError.Exponent;
        }

        if (raw.SequenceEqual("-0"u8))
        {
            return CanonicalJsonError.NegativeZero;
        }

        // The grammar is already valid, so a failure here can only be a value beyond the range of long.
        if (!Utf8Parser.TryParse(raw, out long parsed, out var consumed) || consumed != raw.Length)
        {
            return CanonicalJsonError.IntegerOutOfRange;
        }

        value = parsed;
        return CheckRange(parsed);
    }

    public static CanonicalJsonError CheckRange(long value) =>
        value is > MaxInteger or < -MaxInteger ? CanonicalJsonError.IntegerOutOfRange : CanonicalJsonError.None;

    public static bool HasLoneSurrogate(ReadOnlySpan<char> text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                return true;
            }
        }

        return false;
    }
}
