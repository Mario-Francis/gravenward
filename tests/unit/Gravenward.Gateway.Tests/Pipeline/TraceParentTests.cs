using System.Diagnostics;
using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Tests.Pipeline;

// T13: trace_id (section 7.2) from a valid W3C traceparent of version 00 only. T16: the same check gives the span's
// remote parent, with the caller's flags and tracestate (TEL-1).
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

    [Theory]
    [InlineData("01", ActivityTraceFlags.Recorded)]
    [InlineData("00", ActivityTraceFlags.None)]
    [InlineData("03", ActivityTraceFlags.Recorded)]
    public void ValidHeaderGivesTheRemoteParent(string flags, ActivityTraceFlags expected)
    {
        var headers = new HeaderDictionary
        {
            ["traceparent"] = $"00-{_traceId}-00f067aa0ba902b7-{flags}",
            ["tracestate"] = new StringValues(["a=1", "b=2"]),
        };

        var incoming = TraceParent.Read(headers);

        Assert.NotNull(incoming);
        Assert.Equal(_traceId, incoming.TraceId);
        Assert.Equal(_traceId, incoming.Context.TraceId.ToHexString());
        Assert.Equal("00f067aa0ba902b7", incoming.Context.SpanId.ToHexString());
        Assert.Equal(expected, incoming.Context.TraceFlags);
        Assert.Equal("a=1,b=2", incoming.Context.TraceState);
        Assert.True(incoming.Context.IsRemote);
    }

    [Fact]
    public void ValidHeaderWithoutTracestateHasNone()
    {
        var headers = new HeaderDictionary { ["traceparent"] = $"00-{_traceId}-00f067aa0ba902b7-01" };

        Assert.Null(TraceParent.Read(headers)?.Context.TraceState);
    }

    [Theory]
    [InlineData("congo=t61rcWkgMzE")]
    [InlineData("rojo=00f067aa0ba902b7, congo=t61rcWkgMzE")]
    [InlineData("tenant@vendor=x , ,a-b_c*d/e=v v")]
    public void ValidTracestateIsKept(string state)
    {
        var headers = new HeaderDictionary
        {
            ["traceparent"] = $"00-{_traceId}-00f067aa0ba902b7-01",
            ["tracestate"] = state,
        };

        Assert.Equal(state, TraceParent.Read(headers)?.Context.TraceState);
    }

    // W3C Trace Context: a tracestate that is not a valid list, or longer than 512 characters, is left off the span;
    // the trace is still continued.
    [Theory]
    [InlineData("novalue")]
    [InlineData("Upper=1")]
    [InlineData("1key=1")]
    [InlineData("a=1,a=2")]
    [InlineData("a=has,comma=1=2")]
    [InlineData("a= ")]
    [InlineData("a=\u0001")]
    [InlineData("=1")]
    [InlineData("tenant@=1")]
    public void InvalidTracestateIsLeftOff(string state)
    {
        var headers = new HeaderDictionary
        {
            ["traceparent"] = $"00-{_traceId}-00f067aa0ba902b7-01",
            ["tracestate"] = state,
        };

        var incoming = TraceParent.Read(headers);

        Assert.NotNull(incoming);
        Assert.Null(incoming.Context.TraceState);
    }

    [Fact]
    public void TracestateOverFiveHundredTwelveCharactersIsLeftOff()
    {
        // Three members of 252, 252 and 6 characters, with their two commas: 512 in all.
        var longest = "a=" + new string('v', 250) + ",b=" + new string('v', 250) + ",c=vvvv";
        Assert.Equal(TraceParent.MaxStateLength, longest.Length);
        var headers = new HeaderDictionary { ["traceparent"] = $"00-{_traceId}-00f067aa0ba902b7-01" };

        headers["tracestate"] = longest;
        Assert.Equal(longest, TraceParent.Read(headers)?.Context.TraceState);
        headers["tracestate"] = longest + "v";
        Assert.Null(TraceParent.Read(headers)?.Context.TraceState);
    }

    // The span and the audit log agree: a header the audit log takes no trace_id from gives no parent either.
    [Theory]
    [InlineData("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01")]
    [InlineData("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-00000000000000000000000000000000-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7")]
    public void InvalidHeaderGivesNoParent(string header)
    {
        var headers = new HeaderDictionary { ["traceparent"] = header, ["tracestate"] = "a=1" };

        Assert.Null(TraceParent.Read(headers));
        Assert.Null(TraceParent.TraceId(headers));
    }
}
