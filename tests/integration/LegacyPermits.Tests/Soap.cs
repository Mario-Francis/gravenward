using System.Xml.Linq;

namespace LegacyPermits.Tests;

// Test helpers for building SOAP requests and reading replies.
internal static class Soap
{
    public const string ServiceNamespace = "urn:gravenward:samples:legacy-permits";
    public const string Soap11Namespace = "http://schemas.xmlsoap.org/soap/envelope/";
    public const string Soap12Namespace = "http://www.w3.org/2003/05/soap-envelope";
    public const string Soap11ContentType = "text/xml; charset=utf-8";
    public const string Soap12ContentType = "application/soap+xml; charset=utf-8";

    public static readonly Uri Endpoint = new("/PermitService.asmx", UriKind.Relative);
    public static readonly XNamespace Service = ServiceNamespace;
    public static readonly XNamespace Soap12 = Soap12Namespace;

    public static string Envelope11(string operation) =>
        $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{Soap11Namespace}"><soap:Body>{operation}</soap:Body></soap:Envelope>""";

    public static string Envelope12(string operation) =>
        $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{Soap12Namespace}"><soap:Body>{operation}</soap:Body></soap:Envelope>""";

    public static string GetPermit(string permitId) =>
        $"""<GetPermit xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></GetPermit>""";

    public static string GetPermitStatus(string permitId) =>
        $"""<GetPermitStatus xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></GetPermitStatus>""";

    public static string DeletePermit(string permitId) =>
        $"""<DeletePermit xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></DeletePermit>""";

    public static string SubmitPermit(string applicantName) =>
        $"""<SubmitPermit xmlns="{ServiceNamespace}"><ApplicantName>{applicantName}</ApplicantName><Address>400 Example Street</Address><PermitType>Building</PermitType></SubmitPermit>""";

    // The text of the one service element with this local name.
    public static string Value(XDocument document, string name) => document.Descendants(Service + name).Single().Value;
}
