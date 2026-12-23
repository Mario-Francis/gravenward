using Gravenward.Gateway.Pipeline;
using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Tests.Pipeline;

// T13: trace_id (section 7.2) from a valid W3C traceparent of version 00 only.
public sealed class TraceParentTests
{
    private const string _traceId = "4bf92f3577b34da6a3ce929d0e0e4736";

    [Theory]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")]
    public void ValidHeaderGivesItsTraceId(string header)
    {
        Assert.Equal(_traceId, TraceParent.TraceId(new StringValues(header)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-")]
    [InlineData(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01")]
    [InlineData("00-00000000000000000000000000000000-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0x")]
    [InlineData("00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01")]
    public void InvalidHeaderGivesNone(string header)
    {
        Assert.Null(TraceParent.TraceId(new StringValues(header)));
    }

    [Fact]
    public void MissingOrRepeatedHeaderGivesNone()
    {
        const string header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        Assert.Null(TraceParent.TraceId(StringValues.Empty));
        Assert.Null(TraceParent.TraceId(new StringValues([header, header])));
    }
}
