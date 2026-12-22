using System.Runtime.InteropServices;
using System.Text;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// POL-7 on the request target as received. Kestrel decodes the path and then removes dot segments, so
/// <c>/a/%2e%2e/admin</c> reaches <see cref="HttpRequest.Path"/> as <c>/admin</c>; this check sees the dots first. Its
/// result goes to the decision engine, which denies at the path step (section 6.3 step 2) together with
/// <see cref="Core.Paths.PathCheck"/> on the decoded path.
/// </summary>
internal static class RawTargetCheck
{
    private static readonly UTF8Encoding _strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// True when a path segment of <paramref name="rawTarget"/> is <c>.</c> or <c>..</c> after one round of
    /// percent-decoding, cannot be decoded, or the target has no path to check (asterisk form, authority form).
    /// </summary>
    public static bool IsRejected(string? rawTarget)
    {
        if (string.IsNullOrEmpty(rawTarget))
        {
            return false;
        }

        if (!TryGetPath(rawTarget, out var path))
        {
            return true;
        }

        var end = path.IndexOfAny('?', '#');
        if (end >= 0)
        {
            path = path[..end];
        }

        foreach (var range in path.Split('/'))
        {
            if (!TryDecode(path[range], out var segment) || segment is "." or "..")
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryGetPath(string rawTarget, out ReadOnlySpan<char> path)
    {
        path = default;
        if (rawTarget[0] == '/')
        {
            path = rawTarget;
            return true;
        }

        // Absolute form, such as http://host/path: the path starts after the authority, and may be absent.
        var schemeEnd = rawTarget.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0)
        {
            return false;
        }

        var afterScheme = rawTarget.AsSpan(schemeEnd + 3);
        var authorityEnd = afterScheme.IndexOfAny('/', '?', '#');
        path = authorityEnd >= 0 && afterScheme[authorityEnd] == '/' ? afterScheme[authorityEnd..] : ReadOnlySpan<char>.Empty;
        return true;
    }

    // Like Kestrel, %2F stays as the three characters; it cannot form a dot segment either way.
    private static bool TryDecode(ReadOnlySpan<char> segment, out string decoded)
    {
        decoded = string.Empty;
        if (segment.IndexOf('%') < 0)
        {
            decoded = segment.ToString();
            return true;
        }

        var bytes = new List<byte>(segment.Length);
        try
        {
            var runStart = 0;
            for (var i = 0; i < segment.Length; i++)
            {
                if (segment[i] != '%')
                {
                    continue;
                }

                if (i + 2 >= segment.Length || !char.IsAsciiHexDigit(segment[i + 1]) || !char.IsAsciiHexDigit(segment[i + 2]))
                {
                    return false;
                }

                bytes.AddRange(_strictUtf8.GetBytes(segment[runStart..i].ToString()));
                var value = (byte)((HexValue(segment[i + 1]) << 4) | HexValue(segment[i + 2]));
                if (value == (byte)'/')
                {
                    bytes.AddRange("%2F"u8);
                }
                else
                {
                    bytes.Add(value);
                }

                i += 2;
                runStart = i + 1;
            }

            bytes.AddRange(_strictUtf8.GetBytes(segment[runStart..].ToString()));
            decoded = _strictUtf8.GetString(CollectionsMarshal.AsSpan(bytes));
            return true;
        }
        catch (Exception ex) when (ex is DecoderFallbackException or EncoderFallbackException)
        {
            return false;
        }
    }

    private static int HexValue(char c) => c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
}
