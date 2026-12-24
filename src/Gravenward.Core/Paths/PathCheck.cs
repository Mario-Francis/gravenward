namespace Gravenward.Core.Paths;

/// <summary>
/// POL-7 request path check. The input is the path as the web server already decoded it; it is never decoded again.
/// </summary>
/// <remarks>
/// For T08: Kestrel removes dot segments before the app sees <c>Request.Path</c>, and running this check on the raw target
/// would reject every percent-encoded path. So split the raw target's path on <c>/</c>, decode each segment once, reject
/// <c>.</c> and <c>..</c>, then run this check on <c>Request.Path</c>.
/// </remarks>
public static class PathCheck
{
    // What the decoder leaves in place of invalid UTF-8 bytes.
    private const char _replacementCharacter = '\uFFFD';

    public static bool IsAllowed(string? decodedPath) => Check(decodedPath, allowTildeDigit: false) == PathCheckResult.Allowed;

    public static bool IsAllowed(string? decodedPath, bool allowTildeDigit) =>
        Check(decodedPath, allowTildeDigit) == PathCheckResult.Allowed;

    public static PathCheckResult Check(string? decodedPath) => Check(decodedPath, allowTildeDigit: false);

    /// <summary>Returns the first problem found. <paramref name="allowTildeDigit"/> is the route's <c>allow_tilde_digit</c>.</summary>
    public static PathCheckResult Check(string? decodedPath, bool allowTildeDigit)
    {
        if (string.IsNullOrEmpty(decodedPath))
        {
            return PathCheckResult.Empty;
        }

        if (decodedPath[0] != '/')
        {
            return PathCheckResult.NoLeadingSlash;
        }

        var segmentStart = 1;
        for (var i = 1; i < decodedPath.Length; i++)
        {
            var c = decodedPath[i];
            if (c == '/')
            {
                var problem = CheckSegment(decodedPath.AsSpan(segmentStart, i - segmentStart), allowTildeDigit);
                if (problem != PathCheckResult.Allowed)
                {
                    return problem;
                }

                segmentStart = i + 1;
            }
            else if (c is '%' or '\\' or ';' or ':')
            {
                return PathCheckResult.ForbiddenCharacter;
            }
            else if (IsLookalike(c))
            {
                return PathCheckResult.LookalikeCharacter;
            }
            else if (char.IsControl(c))
            {
                return PathCheckResult.ControlCharacter;
            }
            else if (char.IsHighSurrogate(c))
            {
                if (i + 1 == decodedPath.Length || !char.IsLowSurrogate(decodedPath[i + 1]))
                {
                    return PathCheckResult.InvalidUnicode;
                }

                // A high surrogate followed by a low one is one valid character; skip the low half.
                i++;
            }
            else if (char.IsLowSurrogate(c) || c == _replacementCharacter)
            {
                return PathCheckResult.InvalidUnicode;
            }
        }

        // The last segment may be empty: a trailing slash, or the root path "/".
        var last = decodedPath.AsSpan(segmentStart);
        return last.IsEmpty ? PathCheckResult.Allowed : CheckSegment(last, allowTildeDigit);
    }

    private static PathCheckResult CheckSegment(ReadOnlySpan<char> segment, bool allowTildeDigit)
    {
        if (segment.IsEmpty)
        {
            return PathCheckResult.EmptySegment;
        }

        if (IsDotSegment(segment))
        {
            return PathCheckResult.DotSegment;
        }

        // Windows/IIS treats "admin." and "admin " as "admin" (POL-7).
        if (segment[^1] is '.' or ' ')
        {
            return PathCheckResult.TrailingDotOrSpace;
        }

        if (!allowTildeDigit && HasTildeDigit(segment))
        {
            return PathCheckResult.ShortName;
        }

        return PathCheckResult.Allowed;
    }

    // Windows 8.3 short names look like "ADMINI~1": a "~" followed by a digit (POL-7).
    private static bool HasTildeDigit(ReadOnlySpan<char> segment)
    {
        for (var i = 0; i < segment.Length - 1; i++)
        {
            if (segment[i] == '~' && char.IsAsciiDigit(segment[i + 1]))
            {
                return true;
            }
        }

        return false;
    }

    // Requirements section 6.4 (POL-7, Draft 29): characters that a backend converting the path to a non-Unicode code
    // page may best-fit to ASCII ones such as '.', '/', '\', ':', '~', a digit or a space. The space separators are the
    // section's own list (today's category Zs but U+0020), not char.GetUnicodeCategory, so a later Unicode version
    // cannot change what is rejected.
    private static bool IsLookalike(char c) =>
        c is (>= '\uFF01' and <= '\uFF5E') // the fullwidth forms of printable ASCII
            or '\u2215' or '\uFE68' or '\uFE52' or '\u2024' // ∕, ﹨, ﹒ and ․
            or '\u00A5' or '\u20A9' // yen and won signs: '\' in the Japanese and Korean code pages
            or '\u00A0' or '\u1680' or (>= '\u2000' and <= '\u200A') or '\u202F' or '\u205F' or '\u3000';

    private static bool IsDotSegment(ReadOnlySpan<char> segment) => segment is "." or "..";
}
