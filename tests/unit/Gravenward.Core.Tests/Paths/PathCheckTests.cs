using System.Globalization;
using Gravenward.Core.Paths;

namespace Gravenward.Core.Tests.Paths;

// Inputs are paths as the web server has already decoded them (POL-7).
public sealed class PathCheckTests
{
    [Theory]
    // The POL-7 test column, as the server would hand them over.
    [InlineData("/a/../admin", PathCheckResult.DotSegment)]
    [InlineData("/a/%2e%2e/admin", PathCheckResult.ForbiddenCharacter)] // a server that left %2e%2e encoded
    [InlineData("/a/%252e%252e/admin", PathCheckResult.ForbiddenCharacter)] // a server that did not decode at all
    [InlineData("/a;x=1/admin", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/a\\..\\admin", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/a//admin", PathCheckResult.EmptySegment)]
    [InlineData("/a\uFF0F..\uFF0Fadmin", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\uFF0E", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\uFF1A\uFF1A$DATA", PathCheckResult.LookalikeCharacter)] // Draft 29
    [InlineData("/ADMINI\uFF5E\uFF11", PathCheckResult.LookalikeCharacter)] // Draft 29
    [InlineData("/a/./admin", PathCheckResult.DotSegment)]
    [InlineData("/a/..", PathCheckResult.DotSegment)]
    [InlineData("/a/../", PathCheckResult.DotSegment)]
    [InlineData("/..", PathCheckResult.DotSegment)]
    [InlineData("/a/.", PathCheckResult.DotSegment)]
    [InlineData("/.", PathCheckResult.DotSegment)]
    [InlineData("/./", PathCheckResult.DotSegment)]
    [InlineData("//", PathCheckResult.EmptySegment)]
    [InlineData("//a", PathCheckResult.EmptySegment)]
    [InlineData("/a//", PathCheckResult.EmptySegment)]
    [InlineData("/a%", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/a\\b", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/a;", PathCheckResult.ForbiddenCharacter)]
    [InlineData("", PathCheckResult.Empty)]
    [InlineData("a/b", PathCheckResult.NoLeadingSlash)]
    [InlineData("\\a", PathCheckResult.NoLeadingSlash)]
    [InlineData(" /a", PathCheckResult.NoLeadingSlash)]
    [InlineData("*", PathCheckResult.NoLeadingSlash)]
    public void RejectsPath(string path, PathCheckResult expected)
    {
        Assert.Equal(expected, PathCheck.Check(path));
        Assert.False(PathCheck.IsAllowed(path));
    }

    [Theory]
    [InlineData("/a\u0000b")]
    [InlineData("/a\tb")]
    [InlineData("/a\nb")]
    [InlineData("/a\rb")]
    [InlineData("/\u001f")]
    [InlineData("/a\u007fb")]
    [InlineData("/a\u0085b")]
    [InlineData("/a\u009f")]
    public void RejectsControlCharacter(string path)
    {
        Assert.Equal(PathCheckResult.ControlCharacter, PathCheck.Check(path));
        Assert.False(PathCheck.IsAllowed(path));
    }

    [Theory]
    [InlineData("/a/%2e%2e/admin")]
    [InlineData("/a/%252e%252e/admin")]
    [InlineData("/a%3bx=1/admin")]
    [InlineData("/a%5c..%5cadmin")]
    [InlineData("/a/%2f/admin")]
    [InlineData("/a/%00/admin")]
    public void RejectsRawTargetBeforeAndAfterOneDecode(string rawTarget)
    {
        var decodedOnce = Uri.UnescapeDataString(rawTarget);

        Assert.False(PathCheck.IsAllowed(rawTarget));
        Assert.False(PathCheck.IsAllowed(decodedOnce));
    }

    [Fact]
    public void DoubleEncodedDotsDecodedOnceAreRejected()
    {
        var decodedOnce = Uri.UnescapeDataString("/a/%252e%252e/admin");

        Assert.Equal("/a/%2e%2e/admin", decodedOnce);
        Assert.Equal(PathCheckResult.ForbiddenCharacter, PathCheck.Check(decodedOnce));
    }

    // POL-7, section 6.4 (Draft 29): a non-Unicode backend's best-fit conversion can turn these into ASCII characters.
    [Theory]
    [InlineData("/a\uFF0E")]
    [InlineData("/a\uFF0Eb")]
    [InlineData("/\uFF0E\uFF0E/admin")]
    [InlineData("/a\uFF0Fb")]
    [InlineData("/a\uFF3C..\uFF3Cadmin")]
    [InlineData("/a\u2215..\u2215admin")]
    [InlineData("/\u2215")]
    [InlineData("/a\uFF01")] // the first fullwidth form
    [InlineData("/a\uFF5E")] // the last: fullwidth tilde
    [InlineData("/admin\uFF1A\uFF1A$DATA")] // fullwidth colons
    [InlineData("/a\uFF1Bx=1/admin")] // fullwidth semicolon
    [InlineData("/a\uFF052e")] // fullwidth percent sign
    [InlineData("/ADMINI\uFF5E\uFF11")] // fullwidth tilde and digit one
    [InlineData("/ADMINI~\uFF11")]
    [InlineData("/\uFF41\uFF44\uFF4D\uFF49\uFF4E")] // fullwidth letters, now inside U+FF01 to U+FF5E
    [InlineData("/\uFF21DMIN")]
    [InlineData("/a\uFF0Db")] // fullwidth hyphen-minus
    [InlineData("/a\uFE68..\uFE68admin")] // small reverse solidus
    [InlineData("/admin\uFE52")] // small full stop
    [InlineData("/admin\u2024")] // one dot leader
    [InlineData("/a\u00A5..\u00A5admin")] // yen sign
    [InlineData("/a\u20A9..\u20A9admin")] // won sign
    [InlineData("/admin\u00A0")] // no-break space
    [InlineData("/admin\u3000")] // ideographic space
    [InlineData("/a\u1680b")]
    [InlineData("/a\u2000b")]
    [InlineData("/a\u2007b")]
    [InlineData("/a\u200Ab")]
    [InlineData("/a\u202Fb")]
    [InlineData("/a\u205Fb")]
    public void RejectsLookalikeCharacter(string path)
    {
        Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check(path));
        Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check(path, allowTildeDigit: true));
    }

    [Fact]
    public void EveryCharacterFromFF01ToFF5EIsRejected()
    {
        for (var c = '\uFF01'; c <= '\uFF5E'; c++)
        {
            Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check("/a" + c + "b"));
        }
    }

    // Section 6.4 lists the space separators by code point. This checks that the list is still category Zs but U+0020
    // in the runtime's Unicode data; if a later Unicode version adds one, the requirement needs a new look.
    [Fact]
    public void SpaceSeparatorsOtherThanSpaceAreExactlyCategoryZs()
    {
        char[] listed =
        [
            '\u00A0', '\u1680', '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007',
            '\u2008', '\u2009', '\u200A', '\u202F', '\u205F', '\u3000',
        ];
        var zs = Enumerable.Range(0, char.MaxValue + 1)
            .Select(code => (char)code)
            .Where(c => c != ' ' && char.GetUnicodeCategory(c) == UnicodeCategory.SpaceSeparator);

        Assert.Equal(listed, zs);
        foreach (var c in listed)
        {
            Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check("/a" + c + "b"));
        }
    }

    [Fact]
    public void NullIsRejected()
    {
        Assert.Equal(PathCheckResult.Empty, PathCheck.Check(null));
        Assert.False(PathCheck.IsAllowed(null));
    }

    // Lone surrogates are built here rather than in InlineData, because test case serialization may not keep them.
    [Fact]
    public void LoneHighSurrogateIsRejected()
    {
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uD800b"));
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uD800"));
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uD800/b"));
    }

    [Fact]
    public void HighSurrogateFollowedByAnotherHighSurrogateIsRejected()
    {
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uD800\uD800\uDC00"));
    }

    [Fact]
    public void LoneLowSurrogateIsRejected()
    {
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uDC00b"));
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/\uDC00"));
    }

    [Fact]
    public void SurrogatePairInWrongOrderIsRejected()
    {
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uDC00\uD800b"));
    }

    [Fact]
    public void ReplacementCharacterIsRejected()
    {
        Assert.Equal(PathCheckResult.InvalidUnicode, PathCheck.Check("/a\uFFFDb"));
    }

    [Fact]
    public void ValidSurrogatePairIsAllowed()
    {
        Assert.Equal(PathCheckResult.Allowed, PathCheck.Check("/emoji/\uD83D\uDE00"));
        Assert.Equal(PathCheckResult.Allowed, PathCheck.Check("/\uD83D\uDE00/b/"));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/a")]
    [InlineData("/a/b/")]
    [InlineData("/a.b/c")]
    [InlineData("/.well-known/x")]
    [InlineData("/a..b")]
    [InlineData("/ünïcode/ok")]
    [InlineData("/a b")]
    [InlineData("/a~b/c-d_e")]
    [InlineData("/a@b+c=d,e")]
    [InlineData("/a~b/c~/~")]
    [InlineData("/api/*")]
    [InlineData("/a\uFF5Fb")] // fullwidth left white parenthesis, just past U+FF5E
    [InlineData("/a\uFF61b")] // halfwidth ideographic full stop: not in section 6.4
    [InlineData("/a\u200Bb")] // zero width space: format, not a space separator
    [InlineData("/caf\u00E9/\u00FCber/\u4E2D")] // é, ü, 中
    public void AllowsPath(string path)
    {
        Assert.Equal(PathCheckResult.Allowed, PathCheck.Check(path));
        Assert.True(PathCheck.IsAllowed(path));
    }
}
