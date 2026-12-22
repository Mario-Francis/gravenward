using System.Security.Cryptography;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-9 and POL-6, a SOAP body is read for the decision and then forwarded unchanged; RTE-18 the limit while forwarding.
public sealed class BodyStreamTests
{
    [Theory]
    [InlineData(0, 1000)]
    [InlineData(10, 1000)]
    [InlineData(16 * 1024, 40 * 1024)]
    [InlineData(40 * 1024, 40 * 1024)]
    public async Task ReplayGivesTheRecordedBytesThenTheRest(int readForDecision, int total)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var original = RandomNumberGenerator.GetBytes(total);
        using var inner = new MemoryStream(original);
        await using var body = new ReplayableBodyStream(inner, maxRecordedBytes: 64 * 1024);

        var decisionRead = new byte[readForDecision];
        await body.ReadExactlyAsync(decisionRead, cancellationToken);
        body.StartReplay();
        using var forwarded = new MemoryStream();
        await body.CopyToAsync(forwarded, 1000, cancellationToken);

        Assert.Equal(readForDecision, body.RecordedBytes);
        Assert.Equal(original, forwarded.ToArray());
    }

    [Fact]
    public async Task RecordingPastTheCapIsAFault()
    {
        using var inner = new MemoryStream(new byte[100]);
        await using var body = new ReplayableBodyStream(inner, maxRecordedBytes: 50);

        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await body.ReadExactlyAsync(new byte[100], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task BodyWithinTheLimitPassesUnchanged()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var original = RandomNumberGenerator.GetBytes(5000);
        using var inner = new MemoryStream(original);
        var passed = 0;
        await using var limited = new BodyLimitStream(inner, 5000, () => passed++);
        using var copy = new MemoryStream();

        await limited.CopyToAsync(copy, cancellationToken);

        Assert.Equal(original, copy.ToArray());
        Assert.Equal(0, passed);
    }

    [Fact]
    public async Task PassingTheLimitCallsBackOnceAndThrows()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var inner = new MemoryStream(new byte[5001]);
        var passed = 0;
        await using var limited = new BodyLimitStream(inner, 5000, () => passed++);
        using var copy = new MemoryStream();

        await Assert.ThrowsAsync<BodyTooLargeException>(() => limited.CopyToAsync(copy, 1000, cancellationToken));
        await Assert.ThrowsAsync<BodyTooLargeException>(async () => await limited.ReadAtLeastAsync(new byte[10], 1, throwOnEndOfStream: false, cancellationToken));

        Assert.Equal(1, passed);
        Assert.InRange(copy.Length, 0, 5000);
    }
}
