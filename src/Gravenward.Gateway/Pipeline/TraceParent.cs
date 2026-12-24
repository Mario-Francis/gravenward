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

    /// <summary>
    /// The longest <c>tracestate</c> a span takes, the length W3C Trace Context asks every vendor to pass on.
    /// </summary>
    public const int MaxStateLength = 512;

    private const int _maxStateMembers = 32;
    private const int _maxKeyLength = 256;
    private const int _maxTenantLength = 241;
    private const int _maxSystemLength = 14;
    private const int _maxValueLength = 256;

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
        var context = new ActivityContext(
            ActivityTraceId.CreateFromString(traceId),
            ActivitySpanId.CreateFromString(text.Slice(_parentIdStart, _parentIdLength)),
            (ActivityTraceFlags)(flags & (byte)ActivityTraceFlags.Recorded),
            ValidState(headers[StateHeaderName]),
            isRemote: true);
        return new IncomingTrace(traceId.ToString(), context);
    }

    /// <summary>
    /// The <c>tracestate</c> header lines joined with commas, as W3C Trace Context combines them, when the result is a
    /// valid list of at most <see cref="MaxStateLength"/> characters; null otherwise, and the span then has none. The
    /// header itself is forwarded as it came either way.
    /// </summary>
    internal static string? ValidState(StringValues values)
    {
        if (values.Count == 0)
        {
            return null;
        }

        var state = values.ToString();
        if (state.Length > MaxStateLength)
        {
            return null;
        }

        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in state.Split(','))
        {
            var member = raw.AsSpan().Trim(" \t");
            if (member.IsEmpty)
            {
                continue;
            }

            var equals = member.IndexOf('=');
            if (equals < 0
                || !IsStateKey(member[..equals])
                || !IsStateValue(member[(equals + 1)..])
                || !keys.Add(member[..equals].ToString())
                || keys.Count > _maxStateMembers)
            {
                return null;
            }
        }

        return keys.Count == 0 ? null : state;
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

    // key = simple-key / tenant-id "@" system-id
    private static bool IsStateKey(ReadOnlySpan<char> key)
    {
        var at = key.IndexOf('@');
        if (at < 0)
        {
            return key.Length is > 0 and <= _maxKeyLength && IsLowerAlpha(key[0]) && AreKeyChars(key[1..]);
        }

        var tenant = key[..at];
        var system = key[(at + 1)..];
        return tenant.Length is > 0 and <= _maxTenantLength
            && (IsLowerAlpha(tenant[0]) || char.IsAsciiDigit(tenant[0]))
            && AreKeyChars(tenant[1..])
            && system.Length is > 0 and <= _maxSystemLength
            && IsLowerAlpha(system[0])
            && AreKeyChars(system[1..]);
    }

    private static bool AreKeyChars(ReadOnlySpan<char> text)
    {
        foreach (var c in text)
        {
            if (!(IsLowerAlpha(c) || char.IsAsciiDigit(c) || c is '_' or '-' or '*' or '/'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLowerAlpha(char c) => c is >= 'a' and <= 'z';

    // value = 0*255(chr) nblk-chr, where chr is printable ASCII but "," and "=", and nblk-chr is chr but space.
    private static bool IsStateValue(ReadOnlySpan<char> value)
    {
        if (value.Length is 0 or > _maxValueLength || value[^1] == ' ')
        {
            return false;
        }

        foreach (var c in value)
        {
            if (c is < ' ' or > '~' or ',' or '=')
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>
/// A valid incoming <c>traceparent</c>: its trace ID, as the audit log records it, and the remote parent.
/// </summary>
internal sealed record IncomingTrace(string TraceId, ActivityContext Context);
