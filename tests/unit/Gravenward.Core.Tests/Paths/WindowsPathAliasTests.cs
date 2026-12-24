using Gravenward.Core.Paths;

namespace Gravenward.Core.Tests.Paths;

public sealed class WindowsPathAliasTests
{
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
    [InlineData("/a\uFF0F..\uFF0Fadmin")]
    [InlineData("/admin\uFF0E")]
    [InlineData("/admin\uFF1A\uFF1A$DATA")]
    [InlineData("/ADMINI\uFF5E\uFF11")]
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
    [InlineData("/a\uFF0F..\uFF0Fadmin", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\uFF0E", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\uFF1A\uFF1A$DATA", PathCheckResult.LookalikeCharacter)] // section 6.4, Draft 29
    [InlineData("/ADMINI\uFF5E\uFF11", PathCheckResult.LookalikeCharacter)]
    [InlineData("/ADMINI\uFF5E1", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\u3000", PathCheckResult.LookalikeCharacter)] // not a trailing space: U+3000 itself is rejected
    [InlineData("/admin\u00A0/x", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\uFE52", PathCheckResult.LookalikeCharacter)]
    [InlineData("/admin\u2024", PathCheckResult.LookalikeCharacter)]
    [InlineData("/a\uFE68..\uFE68admin", PathCheckResult.LookalikeCharacter)]
    [InlineData("/a\u00A5..\u00A5admin", PathCheckResult.LookalikeCharacter)]
    [InlineData("/a\u20A9..\u20A9admin", PathCheckResult.LookalikeCharacter)]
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
        Assert.False(PathCheck.IsAllowed("/ADMINI~1\uFF0E", allowTildeDigit: true));
        Assert.Equal(PathCheckResult.LookalikeCharacter, PathCheck.Check("/ADMINI\uFF5E\uFF11", allowTildeDigit: true));
    }

    [Theory]
    [InlineData("/a~b")]
    [InlineData("/~user/x")]
    [InlineData("/a~")]
    [InlineData("/.well-known/x")]
    [InlineData("/a.b")]
    [InlineData("/a b")]
    [InlineData("/a\uFF61b")]
    [InlineData("/caf\u00E9")]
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
