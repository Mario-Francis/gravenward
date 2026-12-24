using System.Buffers;
using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Gravenward.SecurityTests.Fuzzing;

/// <summary>
/// POL-7 written again from the requirement's own list (Draft 29, with section 6.4's lookalikes), in another way than
/// PathCheck, for the fuzzer to compare with: character rules over the whole path, then segment rules over the parts
/// between slashes.
/// </summary>
internal static partial class PathRules
{
    private const string _forbidden = "%\\;:";

    // Section 6.4: U+FF01 to U+FF5E, U+2215, U+FE68, U+FE52, U+2024, and the yen and won signs. Its space separators
    // are read from the Unicode category in IsAllowed, where PathCheck uses the section's list of code points.
    private static readonly FrozenSet<char> _lookalikes = FrozenSet.Create<char>(
    [
        .. Enumerable.Range(0xFF01, 0xFF5E - 0xFF01 + 1).Select(code => (char)code),
        '\u2215', '\uFE68', '\uFE52', '\u2024', '\u00A5', '\u20A9',
    ]);

    private static readonly UTF8Encoding _strictUtf8 =
        new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static bool IsAllowed(string path, bool allowTildeDigit)
    {
        if (path.Length == 0 || path[0] != '/')
        {
            return false;
        }

        // %, \, ;, : (which covers ::$DATA), section 6.4's lookalikes and space separators but U+0020, control
        // characters (category Cc), and anything that is not valid UTF-16, or is U+FFFD, which a decoder leaves for
        // invalid UTF-8.
        if (path.Any(c => _forbidden.Contains(c, StringComparison.Ordinal)
                || _lookalikes.Contains(c)
                || (c != ' ' && CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.SpaceSeparator)
                || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Control
                || c == '\uFFFD'))
        {
            return false;
        }

        try
        {
            _strictUtf8.GetByteCount(path);
        }
        catch (EncoderFallbackException)
        {
            return false;
        }

        // The last segment may be empty: "/" and a trailing slash. Any other empty segment is "//".
        var segments = path[1..].Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (segment.Length == 0)
            {
                if (i < segments.Length - 1)
                {
                    return false;
                }

                continue;
            }

            if (segment is "." or ".." || segment.EndsWith('.') || segment.EndsWith(' '))
            {
                return false;
            }

            if (!allowTildeDigit && ShortName().IsMatch(segment))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// RawTargetCheck's rule written again: the path of the target (origin form, or what follows the authority in
    /// absolute form) up to the first <c>?</c> or <c>#</c>, split at <c>/</c>; rejected when a segment, decoded once as
    /// strict UTF-8, fails to decode or is <c>.</c> or <c>..</c>, and when there is no path to check.
    /// </summary>
    public static bool IsRawTargetRejected(string target)
    {
        if (target.Length == 0)
        {
            return false;
        }

        string path;
        if (target[0] == '/')
        {
            path = target;
        }
        else if (target.IndexOf("://", StringComparison.Ordinal) is var schemeEnd and > 0)
        {
            var afterScheme = target[(schemeEnd + 3)..];
            var authority = afterScheme.TakeWhile(c => c is not ('/' or '?' or '#')).Count();
            path = authority < afterScheme.Length && afterScheme[authority] == '/'
                ? afterScheme[authority..]
                : string.Empty;
        }
        else
        {
            return true;
        }

        path = path.Split('?', '#')[0];
        return path.Split('/').Any(segment => DecodeOnce(segment) is null or "." or "..");
    }

    // Each %XX becomes its byte and every other character its UTF-8 bytes; null when an escape is short or not hex, a
    // character is a lone surrogate, or the bytes are not UTF-8. A segment with no '%' is taken as it is.
    private static string? DecodeOnce(string segment)
    {
        if (!segment.Contains('%', StringComparison.Ordinal))
        {
            return segment;
        }

        var bytes = new List<byte>();
        var buffer = new byte[4];
        for (var i = 0; i < segment.Length;)
        {
            if (segment[i] == '%')
            {
                if (i + 3 > segment.Length
                    || !byte.TryParse(
                        segment.AsSpan(i + 1, 2),
                        NumberStyles.AllowHexSpecifier,
                        CultureInfo.InvariantCulture,
                        out var value))
                {
                    return null;
                }

                bytes.Add(value);
                i += 3;
                continue;
            }

            if (Rune.DecodeFromUtf16(segment.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                return null;
            }

            bytes.AddRange(buffer.AsSpan(0, rune.EncodeToUtf8(buffer)));
            i += used;
        }

        try
        {
            return _strictUtf8.GetString(bytes.ToArray());
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    [GeneratedRegex("~[0-9]", RegexOptions.CultureInvariant)]
    private static partial Regex ShortName();
}
