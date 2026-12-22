using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: RTE-13 identity header values cannot add or split a header.
public sealed class IdentityHeadersTests
{
    [Theory]
    [InlineData("user-1", "user-1")]
    [InlineData("a b", "a%20b")]
    [InlineData("line\r\nX-Injected: 1", "line%0D%0AX-Injected:%201")]
    [InlineData("100%", "100%25")]
    [InlineData("%41", "%2541")]
    [InlineData("tab\there", "tab%09here")]
    [InlineData("del\u007F", "del%7F")]
    [InlineData("Zoë", "Zo%C3%AB")]
    [InlineData("日本", "%E6%97%A5%E6%9C%AC")]
    [InlineData("!~\"<>", "!~\"<>")]
    public void EverythingOutsideVisibleAsciiAndPercentIsEncoded(string value, string expected)
    {
        Assert.Equal(expected, IdentityHeaders.Encode(value));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NoValueMeansNoHeader(string? value)
    {
        Assert.Null(IdentityHeaders.Encode(value));
    }

    [Fact]
    public void EncodedValueIsVisibleAsciiOnly()
    {
        var encoded = IdentityHeaders.Encode("\u0000\u001F \u0080\uFFFD😀");

        Assert.NotNull(encoded);
        Assert.All(encoded, c => Assert.InRange(c, '!', '~'));
    }
}
