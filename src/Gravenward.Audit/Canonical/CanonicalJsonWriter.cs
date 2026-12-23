using System.Buffers;
using System.Buffers.Text;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gravenward.Audit.Canonical;

// RFC 8785 output for the values the rules allow. Writing checks the rules again, because a JsonElement or JsonNode
// may not have come through CanonicalJson.TryParse.
internal static class CanonicalJsonWriter
{
    private const string _hexDigits = "0123456789abcdef";

    // skipMember is left out of a top-level object; EntryHash uses it for "hash".
    public static byte[] Write(JsonElement value, string? skipMember)
    {
        var output = new ArrayBufferWriter<byte>();
        WriteElement(output, value, depth: 0, skipMember);
        return output.WrittenSpan.ToArray();
    }

    public static byte[] Write(JsonNode? value)
    {
        var output = new ArrayBufferWriter<byte>();
        WriteNode(output, value, depth: 0);
        return output.WrittenSpan.ToArray();
    }

    // extraMember is written as one more member of the object, without changing the object.
    public static byte[] Write(JsonObject value, KeyValuePair<string, JsonNode?> extraMember)
    {
        var output = new ArrayBufferWriter<byte>();
        WriteObject(output, value, depth: 0, extraMember);
        return output.WrittenSpan.ToArray();
    }

    private static void WriteElement(ArrayBufferWriter<byte> output, JsonElement value, int depth, string? skipMember)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                WriteObject(output, value, depth, skipMember);
                break;
            case JsonValueKind.Array:
                CheckDepth(depth);
                WriteByte(output, (byte)'[');
                var first = true;
                foreach (var item in value.EnumerateArray())
                {
                    if (!first)
                    {
                        WriteByte(output, (byte)',');
                    }

                    first = false;
                    WriteElement(output, item, depth + 1, skipMember: null);
                }

                WriteByte(output, (byte)']');
                break;
            case JsonValueKind.String:
                WriteString(output, GetString(value));
                break;
            case JsonValueKind.Number:
                var error = JsonRules.CheckInteger(JsonMarshal.GetRawUtf8Value(value), out var integer);
                if (error != CanonicalJsonError.None)
                {
                    throw new CanonicalJsonException(error);
                }

                WriteInteger(output, integer);
                break;
            case JsonValueKind.True:
                output.Write("true"u8);
                break;
            case JsonValueKind.False:
                output.Write("false"u8);
                break;
            case JsonValueKind.Null:
                throw new CanonicalJsonException(CanonicalJsonError.NullValue);
            default:
                throw new CanonicalJsonException(CanonicalJsonError.UnsupportedValue);
        }
    }

    private static void WriteObject(ArrayBufferWriter<byte> output, JsonElement value, int depth, string? skipMember)
    {
        CheckDepth(depth);
        var members = new List<KeyValuePair<string, JsonElement>>();
        foreach (var property in value.EnumerateObject())
        {
            members.Add(new(GetName(property), property.Value));
        }

        SortMembers(members);
        WriteByte(output, (byte)'{');
        var first = true;
        foreach (var (name, member) in members)
        {
            if (skipMember is not null && string.Equals(name, skipMember, StringComparison.Ordinal))
            {
                continue;
            }

            WriteMemberName(output, name, ref first);
            WriteElement(output, member, depth + 1, skipMember: null);
        }

        WriteByte(output, (byte)'}');
    }

    private static void WriteNode(ArrayBufferWriter<byte> output, JsonNode? value, int depth)
    {
        switch (value)
        {
            case null:
                throw new CanonicalJsonException(CanonicalJsonError.NullValue);
            case JsonObject jsonObject:
                WriteObject(output, jsonObject, depth, extraMember: null);
                break;
            case JsonArray jsonArray:
                CheckDepth(depth);
                WriteByte(output, (byte)'[');
                for (var i = 0; i < jsonArray.Count; i++)
                {
                    if (i > 0)
                    {
                        WriteByte(output, (byte)',');
                    }

                    WriteNode(output, jsonArray[i], depth + 1);
                }

                WriteByte(output, (byte)']');
                break;
            case JsonValue jsonValue:
                WriteValue(output, jsonValue, depth);
                break;
            default:
                throw new CanonicalJsonException(CanonicalJsonError.UnsupportedValue);
        }
    }

    private static void WriteObject(
        ArrayBufferWriter<byte> output,
        JsonObject value,
        int depth,
        KeyValuePair<string, JsonNode?>? extraMember)
    {
        CheckDepth(depth);
        var members = new List<KeyValuePair<string, JsonNode?>>(value.Count + 1);
        members.AddRange(value);
        if (extraMember is { } extra)
        {
            members.Add(extra);
        }

        SortMembers(members);
        WriteByte(output, (byte)'{');
        var first = true;
        foreach (var (name, member) in members)
        {
            WriteMemberName(output, name, ref first);
            WriteNode(output, member, depth + 1);
        }

        WriteByte(output, (byte)'}');
    }

    // Only values whose JSON form this code writes itself are accepted. A JsonValue built from a double, decimal,
    // date, Guid, enum or any other type is refused, even when System.Text.Json would write it as an integer or string.
    private static void WriteValue(ArrayBufferWriter<byte> output, JsonValue value, int depth)
    {
        if (value.TryGetValue(out JsonElement element))
        {
            WriteElement(output, element, depth, skipMember: null);
            return;
        }

        if (!value.TryGetValue(out object? boxed))
        {
            // Not a .NET value: one of System.Text.Json's own kinds that holds JSON text. Check that text instead.
            WriteJsonText(output, value.ToJsonString(), depth);
            return;
        }

        switch (boxed)
        {
            case JsonElement boxedElement:
                WriteElement(output, boxedElement, depth, skipMember: null);
                break;
            case string text:
                WriteString(output, text);
                break;
            case bool flag:
                output.Write(flag ? "true"u8 : "false"u8);
                break;
            case long number:
                WriteCheckedInteger(output, number);
                break;
            case int number:
                WriteCheckedInteger(output, number);
                break;
            case short number:
                WriteCheckedInteger(output, number);
                break;
            case sbyte number:
                WriteCheckedInteger(output, number);
                break;
            case uint number:
                WriteCheckedInteger(output, number);
                break;
            case ushort number:
                WriteCheckedInteger(output, number);
                break;
            case byte number:
                WriteCheckedInteger(output, number);
                break;
            case ulong number:
                WriteCheckedInteger(output, number > JsonRules.MaxInteger ? long.MaxValue : (long)number);
                break;
            default:
                throw new CanonicalJsonException(CanonicalJsonError.UnsupportedValue);
        }
    }

    private static void WriteJsonText(ArrayBufferWriter<byte> output, string json, int depth)
    {
        var utf8 = Encoding.UTF8.GetBytes(json);
        var error = CanonicalJsonReader.Validate(utf8);
        if (error != CanonicalJsonError.None)
        {
            throw new CanonicalJsonException(error);
        }

        using var document = JsonDocument.Parse(utf8);
        WriteElement(output, document.RootElement, depth, skipMember: null);
    }

    private static void SortMembers<T>(List<KeyValuePair<string, T>> members)
    {
        // Ordinal comparison of .NET strings compares UTF-16 code units, as RFC 8785 section 3.2.3 requires.
        members.Sort(static (a, b) => string.CompareOrdinal(a.Key, b.Key));
        for (var i = 1; i < members.Count; i++)
        {
            if (string.Equals(members[i - 1].Key, members[i].Key, StringComparison.Ordinal))
            {
                throw new CanonicalJsonException(CanonicalJsonError.DuplicateMemberName);
            }
        }
    }

    private static void WriteMemberName(ArrayBufferWriter<byte> output, string name, ref bool first)
    {
        if (!first)
        {
            WriteByte(output, (byte)',');
        }

        first = false;
        WriteString(output, name);
        WriteByte(output, (byte)':');
    }

    private static void WriteString(ArrayBufferWriter<byte> output, string value)
    {
        if (JsonRules.HasLoneSurrogate(value))
        {
            throw new CanonicalJsonException(CanonicalJsonError.LoneSurrogate);
        }

        WriteByte(output, (byte)'"');
        var runStart = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c >= ' ' && c != '"' && c != '\\')
            {
                continue;
            }

            WriteUtf8(output, value.AsSpan(runStart, i - runStart));
            WriteEscape(output, c);
            runStart = i + 1;
        }

        WriteUtf8(output, value.AsSpan(runStart));
        WriteByte(output, (byte)'"');
    }

    // RFC 8785 section 3.2.2.2: the two-character escapes where JSON has them, otherwise \u00 and lowercase hex.
    private static void WriteEscape(ArrayBufferWriter<byte> output, char c)
    {
        var escape = c switch
        {
            '"' => "\\\""u8,
            '\\' => "\\\\"u8,
            '\b' => "\\b"u8,
            '\t' => "\\t"u8,
            '\n' => "\\n"u8,
            '\f' => "\\f"u8,
            '\r' => "\\r"u8,
            _ => default,
        };
        if (!escape.IsEmpty)
        {
            output.Write(escape);
            return;
        }

        output.Write("\\u00"u8);
        WriteByte(output, (byte)_hexDigits[c >> 4]);
        WriteByte(output, (byte)_hexDigits[c & 0xF]);
    }

    private static void WriteUtf8(ArrayBufferWriter<byte> output, ReadOnlySpan<char> text)
    {
        if (text.IsEmpty)
        {
            return;
        }

        var written = Encoding.UTF8.GetBytes(text, output.GetSpan(Encoding.UTF8.GetMaxByteCount(text.Length)));
        output.Advance(written);
    }

    private static void WriteCheckedInteger(ArrayBufferWriter<byte> output, long value)
    {
        var error = JsonRules.CheckRange(value);
        if (error != CanonicalJsonError.None)
        {
            throw new CanonicalJsonException(error);
        }

        WriteInteger(output, value);
    }

    private static void WriteInteger(ArrayBufferWriter<byte> output, long value)
    {
        // 20 bytes hold any long, sign included.
        var destination = output.GetSpan(20);
        if (!Utf8Formatter.TryFormat(value, destination, out var written))
        {
            throw new InvalidOperationException("an integer did not fit its buffer");
        }

        output.Advance(written);
    }

    private static void WriteByte(ArrayBufferWriter<byte> output, byte value)
    {
        output.GetSpan(1)[0] = value;
        output.Advance(1);
    }

    private static void CheckDepth(int depth)
    {
        if (depth >= JsonRules.MaxDepth)
        {
            throw new CanonicalJsonException(CanonicalJsonError.TooDeep);
        }
    }

    // System.Text.Json throws InvalidOperationException for a string it cannot decode, such as an unpaired
    // surrogate escape or invalid UTF-8 in a document that did not come through TryParse. Its inner exception
    // is dropped because that message can quote input bytes (AUD-11).
    private static string GetString(JsonElement value)
    {
        try
        {
            return value.GetString()!;
        }
        catch (InvalidOperationException)
        {
            throw new CanonicalJsonException(CanonicalJsonError.InvalidString);
        }
    }

    private static string GetName(JsonProperty property)
    {
        try
        {
            return property.Name;
        }
        catch (InvalidOperationException)
        {
            throw new CanonicalJsonException(CanonicalJsonError.InvalidString);
        }
    }
}
