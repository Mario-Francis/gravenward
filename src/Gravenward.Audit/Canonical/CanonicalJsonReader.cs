using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace Gravenward.Audit.Canonical;

// Checks raw input against the rules before System.Text.Json builds a document, so that each refusal has its own
// reason. A BOM and invalid UTF-8 are reported first; after that, the first problem in reading order.
internal static class CanonicalJsonReader
{
    private static readonly JsonReaderOptions _readerOptions = new()
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        // One more than the limit, so that this check reports TooDeep before the reader reports a syntax error.
        MaxDepth = JsonRules.MaxDepth + 1,
    };

    public static CanonicalJsonError Validate(ReadOnlySpan<byte> utf8)
    {
        if (utf8.StartsWith("\uFEFF"u8))
        {
            return CanonicalJsonError.ByteOrderMark;
        }

        if (!Utf8.IsValid(utf8))
        {
            return CanonicalJsonError.InvalidUtf8;
        }

        var reader = new Utf8JsonReader(utf8, _readerOptions);

        // One entry per open container: the member names seen so far for an object, null for an array.
        var memberNames = new Stack<HashSet<string>?>();
        try
        {
            while (reader.Read())
            {
                var error = CheckToken(ref reader, memberNames);
                if (error != CanonicalJsonError.None)
                {
                    return error;
                }
            }
        }
        catch (JsonException)
        {
            return CanonicalJsonError.InvalidJson;
        }

        return reader.TokenType == JsonTokenType.None ? CanonicalJsonError.InvalidJson : CanonicalJsonError.None;
    }

    private static CanonicalJsonError CheckToken(ref Utf8JsonReader reader, Stack<HashSet<string>?> memberNames)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
            case JsonTokenType.StartArray:
                if (reader.CurrentDepth >= JsonRules.MaxDepth)
                {
                    return CanonicalJsonError.TooDeep;
                }

                memberNames.Push(
                    reader.TokenType == JsonTokenType.StartObject ? new HashSet<string>(StringComparer.Ordinal) : null);
                return CanonicalJsonError.None;

            case JsonTokenType.EndObject:
            case JsonTokenType.EndArray:
                memberNames.Pop();
                return CanonicalJsonError.None;

            case JsonTokenType.PropertyName:
                if (!TryDecode(reader.ValueSpan, reader.ValueIsEscaped, out var name))
                {
                    return CanonicalJsonError.LoneSurrogate;
                }

                return memberNames.Peek()!.Add(name) ? CanonicalJsonError.None : CanonicalJsonError.DuplicateMemberName;

            case JsonTokenType.String:
                return TryDecode(reader.ValueSpan, reader.ValueIsEscaped, out _)
                    ? CanonicalJsonError.None
                    : CanonicalJsonError.LoneSurrogate;

            case JsonTokenType.Number:
                return JsonRules.CheckInteger(reader.ValueSpan, out _);

            case JsonTokenType.Null:
                return CanonicalJsonError.NullValue;

            default:
                return CanonicalJsonError.None;
        }
    }

    // raw is the text between the quotes, as valid UTF-8 with escapes the reader has already checked for syntax.
    // System.Text.Json is not used to unescape, so that an unpaired surrogate escape is always found here.
    private static bool TryDecode(ReadOnlySpan<byte> raw, bool escaped, out string value)
    {
        if (!escaped)
        {
            // Valid UTF-8 cannot hold a surrogate.
            value = Encoding.UTF8.GetString(raw);
            return true;
        }

        var builder = new StringBuilder(raw.Length);
        while (!raw.IsEmpty)
        {
            var backslash = raw.IndexOf((byte)'\\');
            if (backslash < 0)
            {
                builder.Append(Encoding.UTF8.GetString(raw));
                break;
            }

            builder.Append(Encoding.UTF8.GetString(raw[..backslash]));
            var kind = raw[backslash + 1];
            if (kind == (byte)'u')
            {
                builder.Append((char)ParseHex4(raw.Slice(backslash + 2, 4)));
                raw = raw[(backslash + 6)..];
                continue;
            }

            builder.Append(kind switch
            {
                (byte)'b' => '\b',
                (byte)'t' => '\t',
                (byte)'n' => '\n',
                (byte)'f' => '\f',
                (byte)'r' => '\r',
                _ => (char)kind, // " \ /
            });
            raw = raw[(backslash + 2)..];
        }

        value = builder.ToString();
        return !JsonRules.HasLoneSurrogate(value);
    }

    private static int ParseHex4(ReadOnlySpan<byte> hex)
    {
        var unit = 0;
        foreach (var digit in hex)
        {
            unit = (unit << 4) | (digit <= (byte)'9' ? digit - '0' : (digit | 0x20) - 'a' + 10);
        }

        return unit;
    }
}
