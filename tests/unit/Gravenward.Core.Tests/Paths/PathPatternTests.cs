using Gravenward.Core.Paths;

namespace Gravenward.Core.Tests.Paths;

// T04: rule path patterns (POL-4) and their case rules (POL-8).
public sealed class PathPatternTests
{
    [Theory]
    [InlineData("/api/records/health", "/api/records/health", true)]
    [InlineData("/api/records/health", "/api/records/health/", true)]
    [InlineData("/api/records/health/", "/api/records/health", true)]
    [InlineData("/api/records/health/", "/api/records/health/", true)]
    [InlineData("/api/records/health", "/api/records", false)]
    [InlineData("/api/records/health", "/api/records/health/x", false)]
    [InlineData("/api/records/health", "/api/records/healthz", false)]
    [InlineData("/api/records/health", "/api/records/healt", false)]
    public void ExactPathMatchesOnlyThatPath(string pattern, string path, bool expected)
    {
        Assert.Equal(expected, PathPattern.Parse(pattern).Matches(path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/", "/", true)]
    [InlineData("/", "/a", false)]
    public void RootPatternMatchesOnlyTheRoot(string pattern, string path, bool expected)
    {
        Assert.Equal(expected, PathPattern.Parse(pattern).Matches(path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/api/*/notes", "/api/1/notes")]
    [InlineData("/api/*/notes", "/api/abc/notes/")]
    [InlineData("/api/*", "/api/1")]
    [InlineData("/api/*", "/api/1/")]
    [InlineData("/*", "/a")]
    [InlineData("/*/*", "/a/b")]
    public void StarMatchesOneSegment(string pattern, string path)
    {
        Assert.True(PathPattern.Parse(pattern).Matches(path, caseSensitive: true));
    }

    [Theory]
    // No segment where the star stands.
    [InlineData("/api/*/notes", "/api/notes")]
    [InlineData("/api/*", "/api")]
    [InlineData("/api/*", "/api/")]
    [InlineData("/*", "/")]
    [InlineData("/*/*", "/a")]
    // Two segments where the star stands.
    [InlineData("/api/*/notes", "/api/1/2/notes")]
    [InlineData("/api/*", "/api/1/2")]
    [InlineData("/*", "/a/b")]
    public void StarDoesNotMatchEmptyOrTwoSegments(string pattern, string path)
    {
        Assert.False(PathPattern.Parse(pattern).Matches(path, caseSensitive: true));
    }

    [Theory]
    // Zero segments.
    [InlineData("/api/records/**", "/api/records", true)]
    [InlineData("/api/records/**", "/api/records/", true)]
    // One segment.
    [InlineData("/api/records/**", "/api/records/1", true)]
    [InlineData("/api/records/**", "/api/records/1/", true)]
    // Many segments.
    [InlineData("/api/records/**", "/api/records/1/notes", true)]
    [InlineData("/api/records/**", "/api/records/1/notes/2/x", true)]
    // A trailing slash on the pattern is ignored too.
    [InlineData("/api/records/**/", "/api/records", true)]
    [InlineData("/api/records/**/", "/api/records/1/notes", true)]
    // Combined with a star.
    [InlineData("/api/*/**", "/api/1", true)]
    [InlineData("/api/*/**", "/api/1/2/3", true)]
    [InlineData("/api/*/**", "/api", false)]
    // Not under the fixed part.
    [InlineData("/api/records/**", "/api/recordsX", false)]
    [InlineData("/api/records/**", "/api/recordsX/1", false)]
    [InlineData("/api/records/**", "/api", false)]
    [InlineData("/api/records/**", "/api/other/1", false)]
    [InlineData("/api/records/**", "/", false)]
    public void TrailingDoubleStarMatchesZeroOrMoreSegments(string pattern, string path, bool expected)
    {
        Assert.Equal(expected, PathPattern.Parse(pattern).Matches(path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/a")]
    [InlineData("/a/")]
    [InlineData("/a/b/c")]
    public void RootDoubleStarMatchesEveryPath(string path)
    {
        Assert.True(PathPattern.Parse("/**").Matches(path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/a/../b")]
    [InlineData("/a/./b")]
    [InlineData("/a//b")]
    [InlineData("/a;x=1/b")]
    [InlineData("/a/%2e%2e/b")]
    [InlineData("/a\\b")]
    [InlineData("/a\u0000b")]
    [InlineData("a/b")]
    [InlineData("")]
    public void PathThatFailsThePathCheckThrows(string path)
    {
        var pattern = PathPattern.Parse("/**");
        Assert.Throws<ArgumentException>("path", () => pattern.Matches(path, caseSensitive: false));
        Assert.Throws<ArgumentException>("path", () => pattern.Matches(path, caseSensitive: true));
    }

    [Fact]
    public void PathWithLoneSurrogateThrows()
    {
        var pattern = PathPattern.Parse("/**");
        Assert.Throws<ArgumentException>("path", () => pattern.Matches("/a\uD800", caseSensitive: false));
    }

    [Theory]
    [InlineData("")]
    [InlineData("api")]
    [InlineData("api/*")]
    [InlineData("//")]
    [InlineData("/a//b")]
    [InlineData("/a*")]
    [InlineData("/a/*b")]
    [InlineData("/a/b**")]
    [InlineData("/a/***")]
    [InlineData("/**/a")]
    [InlineData("/a/**/b")]
    [InlineData("/a/**/**")]
    [InlineData("/a/../b")]
    [InlineData("/a;b")]
    public void InvalidPatternThrows(string pattern)
    {
        Assert.Throws<ArgumentException>(() => PathPattern.Parse(pattern));
    }

    [Fact]
    public void NullPatternThrows()
    {
        Assert.Throws<ArgumentNullException>(() => PathPattern.Parse(null!));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/api/records/**/")]
    [InlineData("/Api/*")]
    public void TextIsThePatternAsWritten(string pattern)
    {
        var parsed = PathPattern.Parse(pattern);

        Assert.Equal(pattern, parsed.Text);
        Assert.Equal(pattern, parsed.ToString());
    }

    // POL-8: a deny on /admin also blocks /Admin, unless the route sets case_sensitive_paths: true.
    [Theory]
    [InlineData("/admin")]
    [InlineData("/Admin")]
    [InlineData("/ADMIN")]
    [InlineData("/ADMIN/")]
    [InlineData("/aDmIn")]
    public void CaseInsensitiveByDefault(string path)
    {
        Assert.True(PathPattern.Parse("/admin").Matches(path, caseSensitive: false));
    }

    [Theory]
    [InlineData("/Admin")]
    [InlineData("/ADMIN")]
    [InlineData("/ADMIN/")]
    public void CaseSensitiveWhenTheRouteSaysSo(string path)
    {
        Assert.False(PathPattern.Parse("/admin").Matches(path, caseSensitive: true));
    }

    [Fact]
    public void CaseSensitiveStillMatchesTheSameCase()
    {
        Assert.True(PathPattern.Parse("/admin").Matches("/admin/", caseSensitive: true));
    }

    [Theory]
    [InlineData("/admin/*", "/ADMIN/users", true)]
    [InlineData("/Admin/**", "/admin/users/1", true)]
    [InlineData("/api/records/**", "/API/Records", true)]
    [InlineData("/admin/*", "/ADMIN/users/1", false)]
    public void CaseRulesApplyWithWildcards(string pattern, string path, bool expected)
    {
        Assert.Equal(expected, PathPattern.Parse(pattern).Matches(path, caseSensitive: false));
    }

    [Fact]
    public void NonAsciiLettersFoldCaseWhenCaseInsensitive()
    {
        var pattern = PathPattern.Parse("/ünïcode/ok");

        Assert.True(pattern.Matches("/ÜNÏCODE/OK", caseSensitive: false));
        Assert.True(pattern.Matches("/Ünïcode/ok/", caseSensitive: false));
        Assert.False(pattern.Matches("/ÜNÏCODE/OK", caseSensitive: true));
        Assert.True(pattern.Matches("/ünïcode/ok", caseSensitive: true));
    }
}
