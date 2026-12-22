namespace Gravenward.Core.Paths;

/// <summary>
/// The request path check (POL-7). The input is the path exactly as the web server already decoded it; this check never
/// decodes it again. Any rejected path gets 400 <c>path_rejected</c>. Besides the characters and segments the policy loader
/// also rejects in rule paths (<c>PolicyText.CheckPath</c>), it rejects <c>:</c>, invalid UTF-8, and the Windows/IIS
/// aliases: a segment ending in <c>.</c> or a space, and (unless the route allows it) <c>~</c> followed by a digit.
/// </summary>
/// <remarks>
/// Note for T08: Kestrel removes dot segments (<c>/a/../admin</c> becomes <c>/admin</c>) before the app sees
/// <c>Request.Path</c>. Running this whole check on the raw request target would wrongly reject every percent-encoded
/// path (<c>%</c> is forbidden after decoding). Instead, T08 should take the raw target's path (before <c>?</c>), split it
/// on <c>/</c>, percent-decode each segment once, reject if any segment is <c>.</c> or <c>..</c>, and then run this check
/// on <c>Request.Path</c>.
/// </remarks>
public static class PathCheck
{
    /// <summary>The character a UTF-8 decoder puts in place of bytes that are not valid UTF-8.</summary>
    private const char _replacementCharacter = '\uFFFD';

    /// <summary>True when <paramref name="decodedPath"/> passes every POL-7 check, including the 8.3 short-name check.</summary>
    public static bool IsAllowed(string? decodedPath) => Check(decodedPath, allowTildeDigit: false) == PathCheckResult.Allowed;

    /// <summary>
    /// True when <paramref name="decodedPath"/> passes every POL-7 check. With <paramref name="allowTildeDigit"/> set
    /// (the route's <c>allow_tilde_digit: true</c>), a segment with <c>~</c> followed by a digit is allowed.
    /// </summary>
    public static bool IsAllowed(string? decodedPath, bool allowTildeDigit) =>
        Check(decodedPath, allowTildeDigit) == PathCheckResult.Allowed;

    /// <summary>Checks <paramref name="decodedPath"/>, including the 8.3 short-name check, and returns the first problem found.</summary>
    public static PathCheckResult Check(string? decodedPath) => Check(decodedPath, allowTildeDigit: false);

    /// <summary>
    /// Checks <paramref name="decodedPath"/> and returns the first problem found, or <see cref="PathCheckResult.Allowed"/>.
    /// With <paramref name="allowTildeDigit"/> set, the 8.3 short-name check is skipped (POL-7 <c>allow_tilde_digit</c>).
    /// </summary>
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

    private static bool IsDotSegment(ReadOnlySpan<char> segment) => segment is "." or "..";
}
