using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Tests;

internal static class CanonicalTestHelpers
{
    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    public static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    // Parses with CanonicalJson.TryParse, which must accept the input, and returns the canonical bytes.
    public static byte[] Canonicalize(byte[] utf8)
    {
        Assert.True(CanonicalJson.TryParse(utf8, out var document, out var error), $"refused: {error}");
        using (document)
        {
            Assert.Equal(CanonicalJsonError.None, error);
            return CanonicalJson.Serialize(document.RootElement);
        }
    }

    public static CanonicalJsonError ParseError(byte[] utf8)
    {
        var accepted = CanonicalJson.TryParse(utf8, out var document, out var error);
        document?.Dispose();
        Assert.False(accepted);
        Assert.Null(document);
        return error;
    }

    // The same value written another way: indented, members in reverse order, and with System.Text.Json's default
    // escaping, which escapes non-ASCII characters and some ASCII ones that canonical form writes raw.
    public static byte[] Reformat(JsonElement value)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            WriteReversed(writer, value);
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static string Nested(string open, string inner, string close, int levels) =>
        string.Concat(Enumerable.Repeat(open, levels)) + inner + string.Concat(Enumerable.Repeat(close, levels));

    private static void WriteReversed(Utf8JsonWriter writer, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in value.EnumerateObject().Reverse())
                {
                    writer.WritePropertyName(property.Name);
                    WriteReversed(writer, property.Value);
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in value.EnumerateArray())
                {
                    WriteReversed(writer, item);
                }

                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(value.GetString());
                break;
            case JsonValueKind.Number:
                writer.WriteNumberValue(value.GetInt64());
                break;
            case JsonValueKind.True:
            case JsonValueKind.False:
                writer.WriteBooleanValue(value.GetBoolean());
                break;
            default:
                throw new InvalidOperationException("the vectors hold no null or undefined values");
        }
    }
}
