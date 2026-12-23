using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Pipeline;

/// <summary>
/// The audit log's <c>trace_id</c> (section 7.2): the trace ID of a valid incoming W3C <c>traceparent</c> header of
/// version 00, <c>00-&lt;32 hex&gt;-&lt;16 hex&gt;-&lt;2 hex&gt;</c> in lowercase, where neither ID is all zeros. Any other
/// value, or more than one header line, gives none. T16 takes it over with the request's trace (TEL-1).
/// </summary>
internal static class TraceParent
{
    public const string HeaderName = "traceparent";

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

    public static string? TraceId(StringValues values)
    {
        if (values.Count != 1 || values[0] is not { Length: _length } value)
        {
            return null;
        }

        var text = value.AsSpan();
        if (!text.StartsWith("00-", StringComparison.Ordinal) || text[35] != '-' || text[52] != '-')
        {
            return null;
        }

        var traceId = text.Slice(_traceIdStart, _traceIdLength);
        var parentId = text.Slice(_parentIdStart, _parentIdLength);
        if (!IsLowerHex(traceId) || !IsLowerHex(parentId) || !IsLowerHex(text.Slice(_flagsStart, 2))
            || IsAllZeros(traceId) || IsAllZeros(parentId))
        {
            return null;
        }

        return traceId.ToString();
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
