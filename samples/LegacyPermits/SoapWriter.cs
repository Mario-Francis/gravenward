using System.Xml.Linq;

namespace LegacyPermits;

// Builds SOAP replies. A reply always uses the SOAP version (and media type) of the request.
internal static class SoapWriter
{
    public static IResult Success(SoapVersion version, XElement content) =>
        Write(version, content, StatusCodes.Status200OK);

    // SOAP 1.1: soap:Client, HTTP 500. SOAP 1.2: soap:Sender, HTTP 400.
    public static IResult ClientFault(SoapVersion version, string reason) =>
        Fault(version, clientError: true, reason);

    // SOAP 1.1: soap:Server, HTTP 500. SOAP 1.2: soap:Receiver, HTTP 500.
    public static IResult ServerFault(SoapVersion version, string reason) =>
        Fault(version, clientError: false, reason);

    private static IResult Fault(SoapVersion version, bool clientError, string reason)
    {
        var envelopeNamespace = version.EnvelopeNamespace();

        if (version == SoapVersion.Soap11)
        {
            var fault11 = new XElement(
                envelopeNamespace + "Fault",
                new XElement("faultcode", clientError ? "soap:Client" : "soap:Server"),
                new XElement("faultstring", reason));
            return Write(version, fault11, StatusCodes.Status500InternalServerError);
        }

        var fault12 = new XElement(
            envelopeNamespace + "Fault",
            new XElement(
                envelopeNamespace + "Code",
                new XElement(envelopeNamespace + "Value", clientError ? "soap:Sender" : "soap:Receiver")),
            new XElement(
                envelopeNamespace + "Reason",
                new XElement(envelopeNamespace + "Text", new XAttribute(XNamespace.Xml + "lang", "en"), reason)));
        var status = clientError ? StatusCodes.Status400BadRequest : StatusCodes.Status500InternalServerError;
        return Write(version, fault12, status);
    }

    private static IResult Write(SoapVersion version, XElement content, int statusCode)
    {
        var envelopeNamespace = version.EnvelopeNamespace();

        // The "soap" prefix is declared on the envelope; fault codes such as "soap:Client" rely on it.
        var envelope = new XElement(
            envelopeNamespace + "Envelope",
            new XAttribute(XNamespace.Xmlns + "soap", envelopeNamespace.NamespaceName),
            new XElement(envelopeNamespace + "Body", content));

        var xml = SoapNames.XmlDeclaration + envelope.ToString(SaveOptions.DisableFormatting);
        return Results.Text(xml, version.MediaType() + "; charset=utf-8", statusCode: statusCode);
    }
}
