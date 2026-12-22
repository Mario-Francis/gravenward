namespace Gravenward.Core.Policy;

public enum RouteProtocol
{
    Http,

    /// <summary>SOAP 1.1 or 1.2. Rules may also match on the SOAP operation (POL-6).</summary>
    Soap,
}
