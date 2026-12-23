using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using static Gravenward.Audit.Tests.CanonicalTestHelpers;

namespace Gravenward.Audit.Tests;

// T10: arrays and objects nest at most 64 deep, the same as JsonDocumentOptions.MaxDepth.
public sealed class DepthLimitTests
{
    [Theory]
    [InlineData("[", "]")]
    [InlineData("{\"a\":", "}")]
    public void SixtyFourLevelsAreAccepted(string open, string close)
    {
        var json = Nested(open, "1", close, 64);

        Assert.Equal(Utf8(json), Canonicalize(Utf8(json)));
    }

    [Theory]
    [InlineData("[", "]", 65)]
    [InlineData("{\"a\":", "}", 65)]
    [InlineData("[", "]", 100_000)]
    public void DeeperInputIsRefused(string open, string close, int levels)
    {
        Assert.Equal(CanonicalJsonError.TooDeep, ParseError(Utf8(Nested(open, "1", close, levels))));
    }

    [Fact]
    public void DeepElementIsRefused()
    {
        var options = new JsonDocumentOptions { MaxDepth = 100 };
        using var accepted = JsonDocument.Parse(Nested("[", "1", "]", 64), options);
        using var refused = JsonDocument.Parse(Nested("[", "1", "]", 65), options);

        Assert.NotEmpty(CanonicalJson.Serialize(accepted.RootElement));
        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(refused.RootElement));

        Assert.Equal(CanonicalJsonError.TooDeep, exception.Error);
    }

    [Fact]
    public void DeepNodeIsRefused()
    {
        Assert.Equal(Utf8(Nested("[", "1", "]", 64)), CanonicalJson.Serialize(NestedArrays(64)));

        var exception = Assert.Throws<CanonicalJsonException>(() => CanonicalJson.Serialize(NestedArrays(65)));

        Assert.Equal(CanonicalJsonError.TooDeep, exception.Error);
    }

    private static JsonNode NestedArrays(int levels)
    {
        JsonNode node = JsonValue.Create(1);
        for (var i = 0; i < levels; i++)
        {
            node = new JsonArray(node);
        }

        return node;
    }
}
