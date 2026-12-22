namespace Gravenward.Gateway.Tests.Settings;

// T07: section 8 settings read by token validation (IDN-3, IDN-12).
public sealed class GatewaySettingsTests
{
    [Fact]
    public void DefaultsApplyWhenNothingIsSet()
    {
        var settings = GatewaySettings.Read(_ => null);

        Assert.Equal(120, settings.ClockSkewSeconds);
        Assert.Equal(TimeSpan.FromMinutes(2), settings.ClockSkew);
        Assert.False(settings.AllowHttpIssuers);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void BlankValuesUseTheDefaults(string value)
    {
        var settings = GatewaySettings.Read(_ => value);

        Assert.Equal(120, settings.ClockSkewSeconds);
        Assert.False(settings.AllowHttpIssuers);
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("1", 1)]
    [InlineData("60", 60)]
    [InlineData("120", 120)]
    public void ClockSkewFrom0To120IsAccepted(string value, int expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.ClockSkewVariable, value));

        Assert.Equal(expected, settings.ClockSkewSeconds);
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("121")]
    [InlineData("abc")]
    [InlineData("1.5")]
    [InlineData("+5")]
    [InlineData(" 5")]
    [InlineData("99999999999")]
    public void OtherClockSkewValuesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(Only(GatewaySettings.ClockSkewVariable, value)));

        Assert.Equal($"GRAVENWARD_CLOCK_SKEW_S must be a whole number of seconds from 0 to 120 (got '{value}')", ex.Message);
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("TRUE", true)]
    [InlineData("True", true)]
    [InlineData("false", false)]
    [InlineData("FALSE", false)]
    public void AllowHttpIssuersAcceptsTrueOrFalse(string value, bool expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AllowHttpIssuersVariable, value));

        Assert.Equal(expected, settings.AllowHttpIssuers);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("1")]
    [InlineData("on")]
    [InlineData("true!")]
    public void OtherAllowHttpIssuersValuesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AllowHttpIssuersVariable, value)));

        Assert.Equal($"GRAVENWARD_ALLOW_HTTP_ISSUERS must be true or false (got '{value}')", ex.Message);
    }

    private static Func<string, string?> Only(string variable, string value) =>
        name => string.Equals(name, variable, StringComparison.Ordinal) ? value : null;
}
