namespace Gravenward.Core.Decisions;

public sealed class DecisionRequest
{
    // The raw Host header value; it may include a port.
    public required string Host { get; init; }

    public required string Method { get; init; }

    // As already decoded by the web server; never decoded again (POL-7).
    public required string Path { get; init; }

    public string? ContentType { get; init; }

    public string? SoapAction { get; init; }

    // Read on SOAP routes only. The engine does not dispose it.
    public Stream? Body { get; init; }
}
