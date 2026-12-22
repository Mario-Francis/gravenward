namespace Gravenward.Gateway.Tokens;

internal enum IssuerLoadResult
{
    Failed,
    Loaded,

    /// <summary>Another issuer has the same discovery <c>issuer</c> value (IDN-11); the gateway is stopping.</summary>
    Conflict,
}
