using System.Xml.Linq;

namespace LegacyPermits;

internal enum SoapVersion
{
    Soap11,
    Soap12,
}

internal static class SoapNames
{
    public const string Soap11MediaType = "text/xml";
    public const string Soap12MediaType = "application/soap+xml";
    public const string XmlDeclaration = """<?xml version="1.0" encoding="utf-8"?>""";

    public static readonly XNamespace Soap11Envelope = "http://schemas.xmlsoap.org/soap/envelope/";
    public static readonly XNamespace Soap12Envelope = "http://www.w3.org/2003/05/soap-envelope";
    public static readonly XNamespace Service = "urn:gravenward:samples:legacy-permits";
}

internal static class SoapVersions
{
    // The media type alone picks the version. Parameters (charset, and the SOAP 1.2 action) are ignored.
    public static SoapVersion? FromContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return null;
        }

        var separator = contentType.IndexOf(';');
        var mediaType = (separator < 0 ? contentType : contentType[..separator]).Trim();

        if (string.Equals(mediaType, SoapNames.Soap11MediaType, StringComparison.OrdinalIgnoreCase))
        {
            return SoapVersion.Soap11;
        }

        if (string.Equals(mediaType, SoapNames.Soap12MediaType, StringComparison.OrdinalIgnoreCase))
        {
            return SoapVersion.Soap12;
        }

        return null;
    }

    public static XNamespace EnvelopeNamespace(this SoapVersion version) =>
        version == SoapVersion.Soap11 ? SoapNames.Soap11Envelope : SoapNames.Soap12Envelope;

    public static string MediaType(this SoapVersion version) =>
        version == SoapVersion.Soap11 ? SoapNames.Soap11MediaType : SoapNames.Soap12MediaType;
}
