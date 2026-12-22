using Gravenward.Core.Paths;

namespace Gravenward.Core.Tests.Paths;

// The test column of POL-7 (requirements Draft 4), including the Windows/IIS alias cases.
public sealed class WindowsPathAliasTests
{
    // Each case is checked as sent and after one decode, as the web server would hand it over.
    [Theory]
    [InlineData("/a/../admin")]
    [InlineData("/a/%2e%2e/admin")]
    [InlineData("/a/%252e%252e/admin")]
    [InlineData("/a;x=1/admin")]
    [InlineData("/a\\..\\admin")]
    [InlineData("/a//admin")]
    [InlineData("/admin.")]
    [InlineData("/admin%20")]
    [InlineData("/admin%2e")]
    [InlineData("/admin./x")]
    [InlineData("/admin...")]
    [InlineData("/admin::$DATA")]
    [InlineData("/ADMINI~1")]
    public void Pol7TestCaseIsRejected(string path)
    {
        Assert.False(PathCheck.IsAllowed(path));
        Assert.False(PathCheck.IsAllowed(Uri.UnescapeDataString(path)));
    }

    [Theory]
    [InlineData("/admin.", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin ", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin./x", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin /x", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin...", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin./", PathCheckResult.TrailingDotOrSpace)]
    [InlineData("/admin::$DATA", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/admin:x", PathCheckResult.ForbiddenCharacter)]
    [InlineData("/ADMINI~1", PathCheckResult.ShortName)]
    [InlineData("/x/PROGRA~2/y", PathCheckResult.ShortName)]
    [InlineData("/ADMINI~1.ASP", PathCheckResult.ShortName)]
    public void WindowsAliasGivesItsReason(string decodedPath, PathCheckResult expected)
    {
        Assert.Equal(expected, PathCheck.Check(decodedPath));
    }

    [Fact]
    public void ShortNamePassesWhenTheRouteAllowsTildeDigit()
    {
        Assert.True(PathCheck.IsAllowed("/ADMINI~1", allowTildeDigit: true));
        Assert.Equal(PathCheckResult.Allowed, PathCheck.Check("/ADMINI~1", allowTildeDigit: true));
    }

    [Fact]
    public void AllowTildeDigitDoesNotAllowOtherAliases()
    {
        Assert.False(PathCheck.IsAllowed("/ADMINI~1.", allowTildeDigit: true));
        Assert.False(PathCheck.IsAllowed("/admin::$DATA", allowTildeDigit: true));
    }

    [Theory]
    [InlineData("/a~b")]
    [InlineData("/~user/x")]
    [InlineData("/a~")]
    [InlineData("/.well-known/x")]
    [InlineData("/a.b")]
    [InlineData("/a b")]
    public void SimilarLookingPathsAreAllowed(string decodedPath)
    {
        Assert.True(PathCheck.IsAllowed(decodedPath));
    }

    [Fact]
    public void PatternMatchingLeavesTheShortNameDecisionToTheRoute()
    {
        // Step 2 already applied the route's allow_tilde_digit setting, so matching accepts the path.
        Assert.True(PathPattern.Parse("/ADMINI~1").Matches("/admini~1", caseSensitive: false));
    }
}
