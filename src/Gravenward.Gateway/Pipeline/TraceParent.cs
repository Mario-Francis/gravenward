using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// A valid incoming W3C <c>traceparent</c> header of version 00, <c>00-&lt;32 hex&gt;-&lt;16 hex&gt;-&lt;2 hex&gt;</c>
/// in lowercase, where neither ID is all zeros. Any other value, or more than one header line, is not valid. The check
/// gives the audit log's <c>trace_id</c> (section 7.7) and the parent of the request's span (TEL-1), so the two always
/// agree: a span continues the caller's trace exactly when the decision entry records its <c>trace_id</c>.
/// </summary>
internal static class TraceParent
{
    public const string HeaderName = "traceparent";
    public const string StateHeaderName = "tracestate";

    private const int _length = 55;
    private const int _traceIdStart = 3;
    private const int _traceIdLength = 32;
    private const int _parentIdStart = 36;
    private const int _parentIdLength = 16;
    private const int _flagsStart = 53;

    public static string? TraceId(IHeaderDictionary headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        return TraceId(headers[HeaderName]);
    }

    public static string? TraceId(StringValues values) =>
        TryParse(values, out var text) ? text.Slice(_traceIdStart, _traceIdLength).ToString() : null;

    /// <summary>
    /// The caller's trace, as the remote parent of the request's span, with its <c>tracestate</c> (TEL-1); null when
    /// the <c>traceparent</c> is not valid, and the span then starts a trace of its own.
    /// </summary>
    public static IncomingTrace? Read(IHeaderDictionary headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        if (!TryParse(headers[HeaderName], out var text))
        {
            return null;
        }

        var traceId = text.Slice(_traceIdStart, _traceIdLength);
        var flags = byte.Parse(
            text.Slice(_flagsStart, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        var state = headers[StateHeaderName];
        var context = new ActivityContext(
            ActivityTraceId.CreateFromString(traceId),
            ActivitySpanId.CreateFromString(text.Slice(_parentIdStart, _parentIdLength)),
            (ActivityTraceFlags)(flags & (byte)ActivityTraceFlags.Recorded),
            state.Count == 0 ? null : state.ToString(),
            isRemote: true);
        return new IncomingTrace(traceId.ToString(), context);
    }

    private static bool TryParse(StringValues values, out ReadOnlySpan<char> text)
    {
        text = default;
        if (values.Count != 1 || values[0] is not { Length: _length } value)
        {
            return false;
        }

        var span = value.AsSpan();
        if (!span.StartsWith("00-", StringComparison.Ordinal) || span[35] != '-' || span[52] != '-')
        {
            return false;
        }

        var traceId = span.Slice(_traceIdStart, _traceIdLength);
        var parentId = span.Slice(_parentIdStart, _parentIdLength);
        if (!IsLowerHex(traceId) || !IsLowerHex(parentId) || !IsLowerHex(span.Slice(_flagsStart, 2))
            || IsAllZeros(traceId) || IsAllZeros(parentId))
        {
            return false;
        }

        text = span;
        return true;
    }

    private static bool IsLowerHex(ReadOnlySpan<char> text)
    {
        foreach (var c in text)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAllZeros(ReadOnlySpan<char> text) => !text.ContainsAnyExcept('0');
}

/// <summary>
/// A valid incoming <c>traceparent</c>: its trace ID, as the audit log records it, and the remote parent.
/// </summary>
internal sealed record IncomingTrace(string TraceId, ActivityContext Context);
