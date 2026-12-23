using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gravenward.Audit.Canonical;

/// <summary>
/// RFC 8785 canonical JSON for audit entries (section 7.3), limited to I-JSON with integers from -(2^53 - 1) to
/// 2^53 - 1, except that Unicode noncharacters are accepted. docs/audit-format.md gives the rules and the test
/// vectors.
/// </summary>
public static class CanonicalJson
{
    private static readonly JsonDocumentOptions _documentOptions = new()
    {
        // The reader has already refused duplicates with their own reason; this is a second check.
        AllowDuplicateProperties = false,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = JsonRules.MaxDepth,
    };

    /// <summary>Parses UTF-8 input that follows the rules. The caller disposes the document.</summary>
    public static bool TryParse(
        ReadOnlySpan<byte> utf8,
        [NotNullWhen(true)] out JsonDocument? document,
        out CanonicalJsonError error)
    {
        document = null;
        error = CanonicalJsonReader.Validate(utf8);
        if (error != CanonicalJsonError.None)
        {
            return false;
        }

        try
        {
            // Parse keeps the memory it is given, so it gets its own copy.
            document = JsonDocument.Parse(utf8.ToArray(), _documentOptions);
            return true;
        }
        catch (JsonException)
        {
            error = CanonicalJsonError.InvalidJson;
            return false;
        }
    }

    /// <summary>
    /// The canonical UTF-8 bytes. Throws <see cref="CanonicalJsonException"/> if the value breaks a rule.
    /// </summary>
    public static byte[] Serialize(JsonElement value) => CanonicalJsonWriter.Write(value, skipMember: null);

    /// <summary>
    /// The canonical UTF-8 bytes of a node tree. A <see cref="JsonValue"/> must hold a string, a bool, an integer type
    /// or a <see cref="JsonElement"/>; anything else, a double included, throws <see cref="CanonicalJsonException"/>.
    /// A null node, at the top or as an array item or member value, throws with
    /// <see cref="CanonicalJsonError.NullValue"/>: leave the member out instead.
    /// </summary>
    public static byte[] Serialize(JsonNode? value) => CanonicalJsonWriter.Write(value);

    public static string ToCanonicalString(JsonElement value) => Encoding.UTF8.GetString(Serialize(value));
}
