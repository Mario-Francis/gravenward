using System.Text.RegularExpressions;

namespace Gravenward.Core.Tests;

// T08: OPS-5 version, commit and build date.
public sealed class BuildInfoTests
{
    [Fact]
    public void VersionLineHasEveryPart()
    {
        var match = Regex.Match(
            BuildInfo.VersionLine, @"\Agravenward (?<version>\S+) \(commit (?<commit>\S+), built (?<date>\S+)\)\z");

        Assert.True(match.Success, BuildInfo.VersionLine);
        Assert.Equal(BuildInfo.Version, match.Groups["version"].Value);
        Assert.Equal(BuildInfo.Commit, match.Groups["commit"].Value);
        Assert.Equal(BuildInfo.BuildDate, match.Groups["date"].Value);
    }

    [Fact]
    public void PartsAreSetOrUnknown()
    {
        Assert.Matches(@"\A[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z", BuildInfo.Version);
        Assert.Matches(@"\A(unknown|[0-9a-f]{12,40})\z", BuildInfo.Commit);
        Assert.Matches(@"\A(unknown|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\z", BuildInfo.BuildDate);
    }

    [Fact]
    public void MissingValuesPrintAsUnknown()
    {
        Assert.Equal("gravenward unknown (commit unknown, built unknown)", BuildInfo.Describe(null, "", "  "));
        Assert.Equal(
            "gravenward 1.2.3 (commit 0123456789ab, built 2026-12-22T10:00:00Z)",
            BuildInfo.Describe("1.2.3", "0123456789ab", "2026-12-22T10:00:00Z"));
    }

    [Theory]
    [InlineData("0.1.0", "0.1.0")]
    [InlineData("0.1.0+0123456789abcdef0123456789abcdef01234567", "0.1.0")]
    [InlineData("1.0.0-rc.1+abc", "1.0.0-rc.1")]
    public void SourceRevisionIsLeftOut(string informationalVersion, string expected)
    {
        Assert.Equal(expected, BuildInfo.WithoutSourceRevision(informationalVersion));
    }

    [Fact]
    public void CommitAndBuildDateComeFromAssemblyMetadata()
    {
        var assembly = typeof(BuildInfo).Assembly;

        Assert.Equal(BuildInfo.Commit, BuildInfo.Metadata(assembly, BuildInfo.CommitKey));
        Assert.Equal(BuildInfo.BuildDate, BuildInfo.Metadata(assembly, BuildInfo.BuildDateKey));
        Assert.Null(BuildInfo.Metadata(assembly, "NoSuchKey"));
    }
}
