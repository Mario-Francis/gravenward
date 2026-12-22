namespace Gravenward.Core.Decisions;

public sealed class DecisionRequest
{
    // The raw Host header value; it may include a port.
    public required string Host { get; init; }

    public required string Method { get; init; }

    // As already decoded by the web server; never decoded again (POL-7).
    public required string Path { get; init; }

    // POL-7 on the request target as received, before the web server removed dot segments. Denied at the path step
    // (section 6.3 step 2), so the route is found first and a request with no route stays no_route.
    public bool RawPathRejected { get; init; }

    public string? ContentType { get; init; }

    public string? SoapAction { get; init; }

    // How many Content-Type and SOAPAction header lines were received. On SOAP routes more than one of either is 400
    // invalid_soap_request (POL-6): the older system might read another line than the one checked. HTTP routes ignore
    // them.
    public int ContentTypeLines { get; init; }

    public int SoapActionLines { get; init; }

    // Read on SOAP routes only. The engine does not dispose it.
    public Stream? Body { get; init; }

    // POL-10: `gravenward policy test` names the SOAP operation in place of a body. When set, SOAP routes take it as the
    // operation and the body, Content-Type and SOAPAction are not read. Internal so that only the CLI can set it: the
    // gateway assembly cannot, so the gateway's operation always comes from the body.
    internal string? SoapOperation { get; init; }
}
