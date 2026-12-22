using System.Text;
using Gravenward.Core.Soap;

namespace Gravenward.Core.Tests.Soap;

internal static class SoapTestRequest
{
    public const string Soap11Namespace = "http://schemas.xmlsoap.org/soap/envelope/";
    public const string Soap12Namespace = "http://www.w3.org/2003/05/soap-envelope";
    public const string Soap11ContentType = "text/xml; charset=utf-8";
    public const string Soap12ContentType = "application/soap+xml; charset=utf-8";
    public const long DefaultLimit = 1_000_000;

    public const string GetPermit = """<m:GetPermit xmlns:m="urn:permits"><m:PermitId>P-1</m:PermitId></m:GetPermit>""";
    public const string DeletePermit = """<m:DeletePermit xmlns:m="urn:permits"><m:PermitId>P-1</m:PermitId></m:DeletePermit>""";

    public static string Envelope11(string body) => Envelope(Soap11Namespace, header: null, body);

    public static string Envelope11(string? header, string body) => Envelope(Soap11Namespace, header, body);

    public static string Envelope12(string body) => Envelope(Soap12Namespace, header: null, body);

    // Envelope content written as is, for structure tests.
    public static string RawEnvelope11(string content) =>
        $"""<soap:Envelope xmlns:soap="{Soap11Namespace}">{content}</soap:Envelope>""";

    public static string Nested(int levels) =>
        string.Concat(Enumerable.Repeat("<d>", levels)) + string.Concat(Enumerable.Repeat("</d>", levels));

    public static async Task<SoapReadResult> ReadAsync(
        string xml,
        string? contentType = Soap11ContentType,
        string? soapAction = null,
        string method = "POST",
        long maxBodyBytes = DefaultLimit)
    {
        await using var body = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        return await SoapOperationReader.ReadAsync(
            method, contentType, soapAction, body, maxBodyBytes, TestContext.Current.CancellationToken);
    }

    // Checks the outcome and its section 7.4 reason code and status.
    public static void AssertOutcome(SoapReadOutcome expected, SoapReadResult result)
    {
        var (code, status) = expected switch
        {
            SoapReadOutcome.Ok => ((string?)null, 200),
            SoapReadOutcome.InvalidSoapRequest => ("invalid_soap_request", 400),
            SoapReadOutcome.InvalidXml => ("invalid_xml", 400),
            SoapReadOutcome.OperationUnknown => ("soap_operation_unknown", 403),
            SoapReadOutcome.ActionMismatch => ("soap_action_mismatch", 403),
            SoapReadOutcome.BodyTooLarge => ("body_too_large", 413),
            _ => throw new ArgumentOutOfRangeException(nameof(expected), expected, null),
        };

        Assert.Equal(expected, result.Outcome);
        Assert.Equal(code, result.ErrorCode);
        Assert.Equal(status, result.StatusCode);
        if (expected != SoapReadOutcome.Ok)
        {
            Assert.Null(result.Operation);
        }
    }

    public static void AssertOperation(string expectedOperation, SoapVersion expectedVersion, SoapReadResult result)
    {
        AssertOutcome(SoapReadOutcome.Ok, result);
        Assert.Equal(expectedOperation, result.Operation);
        Assert.Equal(expectedVersion, result.Version);
    }

    private static string Envelope(string envelopeNamespace, string? header, string body)
    {
        var headerElement = header is null ? string.Empty : "<soap:Header>" + header + "</soap:Header>";
        return $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{envelopeNamespace}">{headerElement}<soap:Body>{body}</soap:Body></soap:Envelope>""";
    }
}
