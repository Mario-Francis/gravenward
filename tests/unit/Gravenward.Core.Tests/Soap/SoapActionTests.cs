using Gravenward.Core.Soap;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Soap;

// T05: the SOAPAction header and the Content-Type action parameter against the Body operation (POL-6).
public sealed class SoapActionTests
{
    [Theory]
    [InlineData("\"urn:x/GetPermit\"")]
    [InlineData("\"urn:x#GetPermit\"")]
    [InlineData("\"http://example.test/permits/GetPermit\"")]
    [InlineData("\"GetPermit\"")]
    [InlineData("GetPermit")]
    [InlineData("  \"urn:x/GetPermit\"  ")]
    public async Task Soap11MatchingSoapActionIsAllowed(string soapAction)
    {
        var result = await ReadAsync(Envelope11(GetPermit), soapAction: soapAction);

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("application/soap+xml; charset=utf-8; action=\"urn:x/GetPermit\"")]
    [InlineData("application/soap+xml; action=\"urn:x#GetPermit\"")]
    [InlineData("application/soap+xml;action=urn:x/GetPermit")]
    [InlineData("application/soap+xml; ACTION=\"GetPermit\"; charset=utf-8")]
    [InlineData("application/soap+xml; action=\"urn:x;v=1/GetPermit\"")]
    public async Task Soap12MatchingActionParameterIsAllowed(string contentType)
    {
        var result = await ReadAsync(Envelope12(GetPermit), contentType);

        AssertOperation("GetPermit", SoapVersion.Soap12, result);
    }

    [Fact]
    public async Task Soap11HeaderSaysGetPermitBodySaysDeletePermitIsDenied()
    {
        var result = await ReadAsync(Envelope11(DeletePermit), soapAction: "\"urn:x/GetPermit\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Fact]
    public async Task Soap12ActionSaysGetPermitBodySaysDeletePermitIsDenied()
    {
        var result = await ReadAsync(Envelope12(DeletePermit), "application/soap+xml; action=\"urn:x/GetPermit\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Theory]
    [InlineData("\"urn:x/GetPermit\"", "urn:x/DeletePermit")]
    [InlineData("\"urn:x/DeletePermit\"", "urn:x/GetPermit")]
    public async Task BothPresentAndOneWrongIsDenied(string soapAction, string actionParameter)
    {
        var contentType = $"text/xml; action=\"{actionParameter}\"";

        var result = await ReadAsync(Envelope11(GetPermit), contentType, soapAction);

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Fact]
    public async Task BothPresentAndMatchingIsAllowed()
    {
        var result = await ReadAsync(
            Envelope12(GetPermit), "application/soap+xml; action=\"urn:x/GetPermit\"", "\"urn:x#GetPermit\"");

        AssertOperation("GetPermit", SoapVersion.Soap12, result);
    }

    [Fact]
    public async Task TwoActionParametersAndOneWrongIsDenied()
    {
        var result = await ReadAsync(
            Envelope12(GetPermit), "application/soap+xml; action=\"urn:x/GetPermit\"; action=\"urn:x/DeletePermit\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Theory]
    [InlineData(GetPermit, "GetPermit")]
    [InlineData(DeletePermit, "DeletePermit")]
    public async Task EmptyQuotedSoapActionIsNotAMismatch(string operationElement, string operation)
    {
        var result = await ReadAsync(Envelope11(operationElement), soapAction: "\"\"");

        AssertOperation(operation, SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("\"   \"")]
    [InlineData("")]
    [InlineData("   ")]
    public async Task BlankSoapActionIsNotChecked(string soapAction)
    {
        var result = await ReadAsync(Envelope11(DeletePermit), soapAction: soapAction);

        AssertOperation("DeletePermit", SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("application/soap+xml; action=\"\"")]
    [InlineData("application/soap+xml; action=\"  \"")]
    [InlineData("application/soap+xml; action=")]
    public async Task BlankActionParameterIsNotChecked(string contentType)
    {
        var result = await ReadAsync(Envelope12(DeletePermit), contentType);

        AssertOperation("DeletePermit", SoapVersion.Soap12, result);
    }

    // Like soap_operation in rules, the comparison is case-sensitive; an empty last segment never matches.
    [Theory]
    [InlineData("\"urn:x/getpermit\"")]
    [InlineData("\"urn:x/GetPermit/\"")]
    [InlineData("\"urn:x#\"")]
    [InlineData("\"urn:x/GetPermitX\"")]
    [InlineData("\"")]
    public async Task NonMatchingSoapActionIsDenied(string soapAction)
    {
        var result = await ReadAsync(Envelope11(GetPermit), soapAction: soapAction);

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Fact]
    public async Task ActionParameterIsCheckedOnSoap11Too()
    {
        var result = await ReadAsync(Envelope11(GetPermit), "text/xml; action=\"urn:x/DeletePermit\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    // The body is decided first: a broken body is not reported as an action mismatch.
    [Fact]
    public async Task EmptyBodyWithSoapActionIsOperationUnknown()
    {
        var result = await ReadAsync(Envelope11(string.Empty), soapAction: "\"urn:x/GetPermit\"");

        AssertOutcome(SoapReadOutcome.OperationUnknown, result);
    }
}
