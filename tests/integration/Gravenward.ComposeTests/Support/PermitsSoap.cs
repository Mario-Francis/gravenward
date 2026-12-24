using System.Text;

namespace Gravenward.ComposeTests.Support;

/// <summary>SOAP 1.1 requests to LegacyPermits through the gateway's permits-soap route.</summary>
internal static class PermitsSoap
{
    public const string ServiceNamespace = "urn:gravenward:samples:legacy-permits";

    public static readonly Uri Endpoint = new("/PermitService.asmx", UriKind.Relative);

    public static string SubmitPermit(string applicantName) =>
        $"""<SubmitPermit xmlns="{ServiceNamespace}"><ApplicantName>{applicantName}</ApplicantName>"""
        + """<Address>400 Example Street</Address><PermitType>Building</PermitType></SubmitPermit>""";

    public static string GetPermitStatus(string permitId) =>
        $"""<GetPermitStatus xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></GetPermitStatus>""";

    public static string GetPermit(string permitId) =>
        $"""<GetPermit xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></GetPermit>""";

    public static string DeletePermit(string permitId) =>
        $"""<DeletePermit xmlns="{ServiceNamespace}"><PermitId>{permitId}</PermitId></DeletePermit>""";

    /// <summary>
    /// A POST of <paramref name="operation"/> in a SOAP 1.1 envelope, with a <c>SOAPAction</c> naming
    /// <paramref name="soapAction"/>, which is the Body operation unless a test says otherwise.
    /// </summary>
    public static HttpRequestMessage Request(string operation, string? token, string soapAction)
    {
        var envelope = """<?xml version="1.0" encoding="utf-8"?>"""
            + """<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">"""
            + $"""<soap:Body>{operation}</soap:Body></soap:Envelope>""";
        var request = new HttpRequestMessage(HttpMethod.Post, Endpoint)
        {
            Content = new StringContent(envelope, Encoding.UTF8, "text/xml"),
        };
        request.Headers.TryAddWithoutValidation("SOAPAction", $"\"{ServiceNamespace}/{soapAction}\"");
        if (token is not null)
        {
            request.Headers.Authorization = Realm.Bearer(token);
        }

        return request;
    }

    /// <summary>The text of the first element with this local name in a LegacyPermits reply.</summary>
    public static string? Value(string reply, string name)
    {
        var document = System.Xml.Linq.XDocument.Parse(reply);
        return document.Descendants().FirstOrDefault(element => element.Name.LocalName == name)?.Value;
    }
}
