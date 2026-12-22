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

    // Read on SOAP routes only. The engine does not dispose it.
    public Stream? Body { get; init; }
}
