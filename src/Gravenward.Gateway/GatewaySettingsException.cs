namespace Gravenward.Gateway;

/// <summary>The message names the variable and the allowed values.</summary>
internal sealed class GatewaySettingsException : Exception
{
    public GatewaySettingsException()
        : base("a gateway setting is not valid")
    {
    }

    public GatewaySettingsException(string message)
        : base(message)
    {
    }

    public GatewaySettingsException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
