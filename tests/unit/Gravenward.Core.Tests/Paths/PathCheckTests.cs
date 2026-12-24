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

    // POL-7 (Draft 28): a non-Unicode backend's best-fit conversion can turn these into '.', '/' and '\'.
    [Theory]
    [InlineData("/a\uFF0E")]
    [InlineData("/a\uFF0Eb")]
    [InlineData("/\uFF0E\uFF0E/admin")]
    [InlineData("/a\uFF0Fb")]
    [InlineData("/a\uFF3C..\uFF3Cadmin")]
    [InlineData("/a\u2215..\u2215admin")]
    [InlineData("/\u2215")]
    public void RejectsLookalikeCharacter(string path)
    {
        Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check(path));
        Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check(path, allowTildeDigit: true));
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
    [InlineData("/\uFF41\uFF44\uFF4D\uFF49\uFF4E")] // fullwidth letters
    [InlineData("/a\uFF0Db")] // fullwidth hyphen-minus
    public void AllowsPath(string path)
    {
        Assert.Equal(PathCheckResult.Allowed, PathCheck.Check(path));
        Assert.True(PathCheck.IsAllowed(path));
    }
}
