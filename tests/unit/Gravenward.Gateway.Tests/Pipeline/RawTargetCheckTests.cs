using Gravenward.Core.Paths;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: POL-7 on the raw request target, before Kestrel's dot segment removal can hide the dots.
public sealed class RawTargetCheckTests
{
    [Theory]
    [InlineData("/a/../admin")]
    [InlineData("/a/./admin")]
    [InlineData("/a/%2e%2e/admin")]
    [InlineData("/a/%2E%2E/admin")]
    [InlineData("/a/%2E/b")]
    [InlineData("/a/.%2e/b")]
    [InlineData("/a/%2e./b")]
    [InlineData("/a/..")]
    [InlineData("/a/%2e%2e?x=1")]
    [InlineData("http://gateway.example.test/a/%2e%2e/admin")]
    [InlineData("*")]
    [InlineData("gateway.example.test:443")]
    public void DotSegmentsAndTargetsWithoutAPathAreRejected(string rawTarget)
    {
        Assert.True(RawTargetCheck.IsRejected(rawTarget));
    }

    [Theory]
    [InlineData("/a/%zz/b")]
    [InlineData("/a/%2/b")]
    [InlineData("/a/%")]
    [InlineData("/a/%FF/b")]
    [InlineData("/a/%C3/b")]
    public void UndecodableSegmentsAreRejected(string rawTarget)
    {
        Assert.True(RawTargetCheck.IsRejected(rawTarget));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/api/records/R-2001")]
    [InlineData("/api/records/R-2001?path=/a/../b")]
    [InlineData("/api/records/.hidden")]
    [InlineData("/api/records/a..b")]
    [InlineData("/api/records/%C3%AB")]
    [InlineData("http://gateway.example.test")]
    [InlineData("http://gateway.example.test?x=/../")]
    public void OrdinaryTargetsPass(string rawTarget)
    {
        Assert.False(RawTargetCheck.IsRejected(rawTarget));
    }

    // Decoded once these are not dot segments, so they pass here, and the decision engine rejects the '%' that
    // Kestrel's single decoding leaves in the path.
    [Theory]
    [InlineData("/a/%252e%252e/b", "/a/%2e%2e/b")]
    [InlineData("/a/%2F/b", "/a/%2F/b")]
    [InlineData("/a/%2e%2F%2e/b", "/a/.%2F./b")]
    public void DoubleEncodingAndEncodedSlashesAreLeftToThePathCheck(string rawTarget, string kestrelPath)
    {
        Assert.False(RawTargetCheck.IsRejected(rawTarget));
        Assert.False(PathCheck.IsAllowed(kestrelPath));
    }
}
