using Gravenward.Core.Paths;

namespace Gravenward.Core.Tests.Paths;

// T04: route path prefixes (section 6.3 step 1): segment boundaries, the root, case and trailing slashes.
public sealed class PathPrefixTests
{
    [Theory]
    [InlineData("/api/records", "/api/records", true)]
    [InlineData("/api/records", "/api/records/", true)]
    [InlineData("/api/records", "/api/records/1", true)]
    [InlineData("/api/records", "/api/records/1/notes/", true)]
    [InlineData("/api/records", "/api/recordsX", false)]
    [InlineData("/api/records", "/api/recordsX/1", false)]
    [InlineData("/api/records", "/api/record", false)]
    [InlineData("/api/records", "/api", false)]
    [InlineData("/api/records", "/", false)]
    [InlineData("/api/records", "/other/api/records", false)]
    public void MatchesAtSegmentBoundaryOnly(string prefix, string path, bool expected)
    {
        Assert.Equal(expected, PathPrefix.Matches(prefix, path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/api/records/", "/api/records", true)]
    [InlineData("/api/records/", "/api/records/", true)]
    [InlineData("/api/records/", "/api/records/1", true)]
    [InlineData("/api/records/", "/api/recordsX", false)]
    [InlineData("/api/records/", "/api", false)]
    public void TrailingSlashOnThePrefixIsIgnored(string prefix, string path, bool expected)
    {
        Assert.Equal(expected, PathPrefix.Matches(prefix, path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/a")]
    [InlineData("/a/")]
    [InlineData("/a/b/c")]
    public void RootMatchesEveryPath(string path)
    {
        Assert.True(PathPrefix.Matches("/", path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/API/Records", true)]
    [InlineData("/api/RECORDS/1", true)]
    [InlineData("/Api/RecordsX", false)]
    public void CaseInsensitiveByDefault(string path, bool expected)
    {
        Assert.Equal(expected, PathPrefix.Matches("/api/records", path, caseSensitive: false));
    }

    [Theory]
    [InlineData("/API/Records", false)]
    [InlineData("/api/RECORDS/1", false)]
    [InlineData("/api/records/1", true)]
    public void CaseSensitiveWhenTheRouteSaysSo(string path, bool expected)
    {
        Assert.Equal(expected, PathPrefix.Matches("/api/records", path, caseSensitive: true));
    }

    [Theory]
    [InlineData("/", "/")]
    [InlineData("/api", "/api")]
    [InlineData("/api/", "/api")]
    [InlineData("/api/records/", "/api/records")]
    public void NormalizeRemovesOneTrailingSlashButKeepsTheRoot(string prefix, string expected)
    {
        Assert.Equal(expected, PathPrefix.Normalize(prefix));
    }
}
