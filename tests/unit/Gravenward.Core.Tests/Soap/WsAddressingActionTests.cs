using Gravenward.Core.Soap;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Soap;

public sealed class WsAddressingActionTests
{
    private const string _wsa2005 = "http://www.w3.org/2005/08/addressing";
    private const string _wsa2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

    [Theory]
    [InlineData(_wsa2005)]
    [InlineData(_wsa2004)]
    public async Task WsaActionNamingAnotherOperationIsActionMismatch(string wsaNamespace)
    {
        var xml = Envelope11(WsaAction(wsaNamespace, "urn:permits/DeletePermit"), GetPermit);

        var result = await ReadAsync(xml, soapAction: "\"\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Theory]
    [InlineData(_wsa2005, "urn:permits/GetPermit")]
    [InlineData(_wsa2004, "urn:permits#GetPermit")]
    [InlineData(_wsa2005, "  GetPermit  ")]
    [InlineData(_wsa2005, "")]
    public async Task WsaActionMatchingTheOperationIsAllowed(string wsaNamespace, string action)
    {
        var result = await ReadAsync(Envelope11(WsaAction(wsaNamespace, action), GetPermit));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task EmptyWsaActionElementIsNotChecked()
    {
        var result = await ReadAsync(Envelope11($"""<wsa:Action xmlns:wsa="{_wsa2005}"/>""", GetPermit));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task WsaActionIsCheckedForSoap12()
    {
        var xml = $"""<soap:Envelope xmlns:soap="{Soap12Namespace}"><soap:Header>{WsaAction(_wsa2005, "urn:x/DeletePermit")}</soap:Header><soap:Body>{GetPermit}</soap:Body></soap:Envelope>""";

        var result = await ReadAsync(xml, contentType: "application/soap+xml; action=\"urn:x/GetPermit\"");

        AssertOutcome(SoapReadOutcome.ActionMismatch, result);
    }

    [Theory]
    [InlineData(_wsa2005, _wsa2005)]
    [InlineData(_wsa2005, _wsa2004)]
    public async Task TwoWsaActionsAreInvalidSoapRequest(string first, string second)
    {
        var header = WsaAction(first, "urn:x/GetPermit") + WsaAction(second, "urn:x/GetPermit");

        var result = await ReadAsync(Envelope11(header, GetPermit));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Fact]
    public async Task ElementInsideWsaActionIsInvalidSoapRequest()
    {
        var header = $"""<wsa:Action xmlns:wsa="{_wsa2005}">urn:x/<b>GetPermit</b></wsa:Action>""";

        var result = await ReadAsync(Envelope11(header, GetPermit));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Fact]
    public async Task ActionInAnotherNamespaceIsIgnored()
    {
        var header = """<x:Action xmlns:x="urn:not-addressing">urn:x/DeletePermit</x:Action>""";

        var result = await ReadAsync(Envelope11(header, GetPermit));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    private static string WsaAction(string wsaNamespace, string action) =>
        $"""<wsa:Action xmlns:wsa="{wsaNamespace}">{action}</wsa:Action>""";
}
