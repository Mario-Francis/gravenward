using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Tests;

// T10: the rules also hold for elements and nodes that did not come through CanonicalJson.TryParse.
public sealed class CanonicalJsonWriterTests
{
    private const long _maxInteger = 9_007_199_254_740_991;

    [Theory]
    [InlineData("1.5", CanonicalJsonError.Fraction)]
    [InlineData("[1.0]", CanonicalJsonError.Fraction)]
    [InlineData("1e3", CanonicalJsonError.Exponent)]
    [InlineData("{\"a\":2E1}", CanonicalJsonError.Exponent)]
    [InlineData("-0", CanonicalJsonError.NegativeZero)]
    [InlineData("9007199254740992", CanonicalJsonError.IntegerOutOfRange)]
    [InlineData("-9007199254740992", CanonicalJsonError.IntegerOutOfRange)]
    [InlineData("123456789012345678901234567890", CanonicalJsonError.IntegerOutOfRange)]
    [InlineData("{\"a\":1,\"a\":1}", CanonicalJsonError.DuplicateMemberName)]
    [InlineData("{\"x\":{\"b\":1,\"\\u0062\":2}}", CanonicalJsonError.DuplicateMemberName)]
    [InlineData("null", CanonicalJsonError.NullValue)]
    [InlineData("{\"a\":null}", CanonicalJsonError.NullValue)]
    [InlineData("[1,null]", CanonicalJsonError.NullValue)]
    [InlineData("{\"caller\":{\"issuer\":\"entra\",\"sub\":null}}", CanonicalJsonError.NullValue)]
    public void ElementBreakingARuleIsRefused(string json, CanonicalJsonError expected)
    {
        // JsonDocument.Parse allows duplicate member names by default.
        using var document = JsonDocument.Parse(json);

        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(document.RootElement));

        Assert.Equal(expected, exception.Error);
    }

    [Theory]
    [InlineData("\"\\ud800\"")]
    [InlineData("[\"a\\udc00\"]")]
    [InlineData("{\"\\ud83d\":1}")]
    public void ElementWithAnUnpairedSurrogateEscapeIsRefused(string json)
    {
        using var document = JsonDocument.Parse(json);

        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(document.RootElement));

        Assert.True(exception.Error is CanonicalJsonError.InvalidString or CanonicalJsonError.LoneSurrogate);
    }

    [Fact]
    public void UndefinedElementIsRefused()
    {
        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(default(JsonElement)));

        Assert.Equal(CanonicalJsonError.UnsupportedValue, exception.Error);
    }

    [Fact]
    public void NodeBuiltInCodeIsSorted()
    {
        var node = new JsonObject
        {
            ["b"] = 1,
            ["a"] = "x\n\u00fc",
            ["c"] = new JsonArray(JsonValue.Create(true), JsonValue.Create(false), JsonValue.Create(-7L)),
            ["B"] = new JsonObject(),
        };

        var canonical = Encoding.UTF8.GetString(CanonicalJson.Serialize(node));

        Assert.Equal("{\"B\":{},\"a\":\"x\\n\u00fc\",\"b\":1,\"c\":[true,false,-7]}", canonical);
    }

    [Fact]
    public void NullNodeIsRefused()
    {
        using var document = JsonDocument.Parse("null");
        JsonNode?[] values =
        [
            null,
            new JsonObject { ["sub"] = null },
            new JsonArray(JsonValue.Create(1), null),
            new JsonObject { ["caller"] = new JsonObject { ["issuer"] = "entra", ["sub"] = null } },
            new JsonObject { ["a"] = JsonValue.Create(document.RootElement) },
            JsonNode.Parse("{\"a\":null}"),
            JsonNode.Parse("[1,null]"),
        ];

        foreach (var value in values)
        {
            var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(value));
            Assert.Equal(CanonicalJsonError.NullValue, exception.Error);
        }
    }

    [Fact]
    public void EveryIntegerTypeIsAccepted()
    {
        var node = new JsonArray(
            JsonValue.Create((sbyte)-1),
            JsonValue.Create((byte)2),
            JsonValue.Create((short)-3),
            JsonValue.Create((ushort)4),
            JsonValue.Create(-5),
            JsonValue.Create(6u),
            JsonValue.Create(_maxInteger),
            JsonValue.Create(-_maxInteger),
            JsonValue.Create((ulong)_maxInteger));

        var canonical = Encoding.UTF8.GetString(CanonicalJson.Serialize(node));

        Assert.Equal(
            "[-1,2,-3,4,-5,6,9007199254740991,-9007199254740991,9007199254740991]",
            canonical);
    }

    [Fact]
    public void IntegerNodeOutsideTheRangeIsRefused()
    {
        JsonNode?[] values =
        [
            JsonValue.Create(_maxInteger + 1),
            JsonValue.Create(-_maxInteger - 1),
            JsonValue.Create(long.MinValue),
            JsonValue.Create(ulong.MaxValue),
            JsonValue.Create((ulong)_maxInteger + 1),
        ];

        foreach (var value in values)
        {
            var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(value));
            Assert.Equal(CanonicalJsonError.IntegerOutOfRange, exception.Error);
        }
    }

    [Fact]
    public void NodeHoldingAnyOtherTypeIsRefused()
    {
        JsonNode?[] values =
        [
            JsonValue.Create(1.0),
            JsonValue.Create(1.5),
            JsonValue.Create(2f),
            JsonValue.Create(3m),
            JsonValue.Create('c'),
            JsonValue.Create(new DateTime(2026, 12, 20, 18, 4, 11, DateTimeKind.Utc)),
            JsonValue.Create(Guid.Empty),
            new JsonObject { ["seq"] = JsonValue.Create(1.0) },
        ];

        foreach (var value in values)
        {
            var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(value));
            Assert.Equal(CanonicalJsonError.UnsupportedValue, exception.Error);
        }
    }

    [Fact]
    public void NodeWithAnUnpairedSurrogateIsRefused()
    {
        JsonNode?[] values =
        [
            JsonValue.Create("a\ud800"),
            JsonValue.Create("\udc00"),
            JsonValue.Create("\ude00\ud83d"),
            new JsonObject { ["\ud83d"] = 1 },
        ];

        foreach (var value in values)
        {
            var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(value));
            Assert.Equal(CanonicalJsonError.LoneSurrogate, exception.Error);
        }
    }

    [Fact]
    public void ParsedElementInsideANodeIsCheckedToo()
    {
        using var document = JsonDocument.Parse("[1,-0]");
        var node = new JsonObject { ["a"] = JsonValue.Create(document.RootElement[1]) };

        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(node));

        Assert.Equal(CanonicalJsonError.NegativeZero, exception.Error);
    }

    [Fact]
    public void ExceptionMessageHoldsNoInput()
    {
        using var document = JsonDocument.Parse("{\"secret-name\":1,\"secret-name\":2}");

        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(document.RootElement));

        Assert.DoesNotContain("secret", exception.Message, StringComparison.Ordinal);
    }
}
