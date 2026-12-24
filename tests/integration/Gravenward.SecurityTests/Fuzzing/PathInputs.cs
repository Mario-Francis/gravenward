using System.Text;

namespace Gravenward.SecurityTests.Fuzzing;

/// <summary>Random paths, as the web server hands them over and as raw targets, weighted to POL-7's cases.</summary>
internal static class PathInputs
{
    // Plain pieces, so many paths are allowed and the comparisons run on both sides.
    private static readonly string[] _plain =
    [
        "a", "admin", "records", "R-2001", "x.y", "a..b", ".well-known", "~user", "a b", "\u00FC", "\uD83D\uDE00", "-",
        "_",
    ];

    private static readonly string[] _tricky =
    [
        ".", "..", "...", "x.", "x ", "~1", "ADMINI~1", "x~9", "~", "%", "%2e", "%2F", "\\", ";", ":", "::$DATA", "\t",
        "\0", "\u007F", "\u0085", "\u009F", "\uFF0E", "\uFF0F", "\uFF3C", "\u2215", "\uFFFD", "\uD800", "\uDC00",
        "\uFF41", "\u00A0", "\u2044", "?", "#", "*", "@", "+", "=", ",", "\u3000",

        // Section 6.4 (Draft 29) and its edges: fullwidth forms (U+FF01 to U+FF5E), the characters either side of that
        // range, ﹨ ﹒ ․ ¥ ₩, more space separators, and U+2025 and the zero width space, which the section leaves out.
        "\uFF1A", "\uFF5E", "\uFF11", "\uFF01", "\uFF5F", "\uFF61", "\uFF00", "\uFE68", "\uFE52", "\u2024", "\u2025",
        "\u00A5", "\u20A9", "\u1680", "\u2000", "\u200A", "\u200B", "\u202F", "\u205F",
    ];

    private static readonly string[] _rawPieces =
    [
        "a", "admin", "x.y", ".", "..", "%2e", "%2E", "%2e%2e", ".%2e", "%2e.", "%252e", "%2F", "%2f", "%5C", "%3B",
        "%3A", "%20", "%00", "%01", "%7F", "%FF", "%C3%BC", "%C0%AE", "%E0%80%AE", "%EF%BC%8F", "%EF%BC%8E",
        "%E2%88%95", "%", "%z", "%zz", "%2", "~1", "ADMINI~1", "\\", ";", ":", "::$DATA", "%3F", "%23", "+", "@", "!",
        "$", "'", "%EF%BC%9A", "%EF%BD%9E", "%EF%BC%91", "%EF%BD%81", "%EF%BD%A1", "%EF%B9%A8", "%EF%B9%92",
        "%E2%80%A4", "%C2%A5", "%E2%82%A9", "%C2%A0", "%E3%80%80", "%E2%80%8B",
    ];

    public static string DecodedPath(Random random)
    {
        var path = new StringBuilder();
        if (random.Next(25) != 0)
        {
            path.Append('/');
        }

        var segments = random.Next(0, 6);
        for (var i = 0; i < segments; i++)
        {
            if (i > 0)
            {
                path.Append(random.Next(20) == 0 ? "//" : "/");
            }

            var pieces = random.Next(1, 4);
            for (var j = 0; j < pieces; j++)
            {
                path.Append(Piece(random));
            }
        }

        if (random.Next(6) == 0)
        {
            path.Append('/');
        }

        return path.ToString();
    }

    /// <summary>The path part of an origin-form target, ASCII only: plain characters and percent-encodings.</summary>
    public static string RawPath(Random random, string prefix)
    {
        var path = new StringBuilder(prefix);
        var segments = random.Next(0, 5);
        for (var i = 0; i < segments; i++)
        {
            path.Append(random.Next(25) == 0 ? "//" : "/");
            var pieces = random.Next(1, 4);
            for (var j = 0; j < pieces; j++)
            {
                path.Append(_rawPieces[random.Next(_rawPieces.Length)]);
            }
        }

        if (random.Next(8) == 0)
        {
            path.Append('/');
        }

        return path.ToString();
    }

    private static string Piece(Random random) => random.Next(10) switch
    {
        < 5 => _plain[random.Next(_plain.Length)],
        < 9 => _tricky[random.Next(_tricky.Length)],
        _ => new string((char)random.Next(0, 0x10000), 1),
    };
}
