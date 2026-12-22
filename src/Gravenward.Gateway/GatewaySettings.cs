using System.Globalization;

namespace Gravenward.Gateway;

/// <summary>Gateway settings from environment variables (section 8, OPS-1).</summary>
internal sealed class GatewaySettings
{
    public const string ClockSkewVariable = "GRAVENWARD_CLOCK_SKEW_S";
    public const string AllowHttpIssuersVariable = "GRAVENWARD_ALLOW_HTTP_ISSUERS";
    public const int DefaultClockSkewSeconds = 120;
    public const int MaxClockSkewSeconds = 120;

    public GatewaySettings(int clockSkewSeconds, bool allowHttpIssuers)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(clockSkewSeconds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(clockSkewSeconds, MaxClockSkewSeconds);
        ClockSkewSeconds = clockSkewSeconds;
        AllowHttpIssuers = allowHttpIssuers;
    }

    /// <summary>IDN-3.</summary>
    public int ClockSkewSeconds { get; }

    public TimeSpan ClockSkew => TimeSpan.FromSeconds(ClockSkewSeconds);

    /// <summary>IDN-12. Recorded in <c>gateway_start</c>.</summary>
    public bool AllowHttpIssuers { get; }

    /// <exception cref="GatewaySettingsException">A variable holds a value that is not allowed.</exception>
    public static GatewaySettings Read(Func<string, string?> getVariable)
    {
        ArgumentNullException.ThrowIfNull(getVariable);
        return new GatewaySettings(ReadClockSkew(getVariable(ClockSkewVariable)), ReadAllowHttpIssuers(getVariable(AllowHttpIssuersVariable)));
    }

    private static int ReadClockSkew(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return DefaultClockSkewSeconds;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds > MaxClockSkewSeconds)
        {
            throw new GatewaySettingsException(string.Create(
                CultureInfo.InvariantCulture,
                $"{ClockSkewVariable} must be a whole number of seconds from 0 to {MaxClockSkewSeconds} (got '{value}')"));
        }

        return seconds;
    }

    private static bool ReadAllowHttpIssuers(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        throw new GatewaySettingsException($"{AllowHttpIssuersVariable} must be true or false (got '{value}')");
    }
}
