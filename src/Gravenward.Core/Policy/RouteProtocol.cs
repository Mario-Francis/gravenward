namespace Gravenward.Core.Policy;

/// <summary>How the gateway reads requests on a route (section 6.1, <c>protocol</c>).</summary>
public enum RouteProtocol
{
    /// <summary>Plain HTTP. Rules match on method and path.</summary>
    Http,

    /// <summary>SOAP 1.1 or 1.2. Rules may also match on the SOAP operation (POL-6).</summary>
    Soap,
}
