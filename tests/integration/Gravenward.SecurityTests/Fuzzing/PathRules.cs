using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Gravenward.SecurityTests.Fuzzing;

/// <summary>
/// POL-7 written again from the requirement's own list (Draft 28), in another way than PathCheck, for the fuzzer to
/// compare with: character rules over the whole path, then segment rules over the parts between slashes.
/// </summary>
internal static partial class PathRules
{
    private const string _forbidden = "%\\;:";
    private const string _lookalikes = "\uFF0E\uFF0F\uFF3C\u2215";
    private static readonly UTF8Encoding _strictUtf8 =
        new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static bool IsAllowed(string path, bool allowTildeDigit)
    {
        if (path.Length == 0 || path[0] != '/')
        {
            return false;
        }

        // %, \, ;, : (which covers ::$DATA), the four lookalikes, control characters (category Cc), and anything that
        // is not valid UTF-16, or is U+FFFD, which a decoder leaves for invalid UTF-8.
        if (path.Any(c => _forbidden.Contains(c, StringComparison.Ordinal)
                || _lookalikes.Contains(c, StringComparison.Ordinal)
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

    [GeneratedRegex("~[0-9]", RegexOptions.CultureInvariant)]
    private static partial Regex ShortName();
}
