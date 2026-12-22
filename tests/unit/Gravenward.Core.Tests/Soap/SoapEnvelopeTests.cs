using Gravenward.Core.Soap;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Soap;

// T05: Envelope and Body structure (POL-6).
public sealed class SoapEnvelopeTests
{
    [Fact]
    public async Task CommentsAndWhitespaceAroundOperationAreSkipped()
    {
        var body = "\n  <!-- first -->\n  " + GetPermit + "\n  <!-- after -->\t\r\n";

        var result = await ReadAsync(Envelope11(body));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task CommentsAndWhitespaceAroundEnvelopePartsAreSkipped()
    {
        var xml = $"""
            <?xml version="1.0" encoding="utf-8"?>
            <!-- before the root -->
            <soap:Envelope xmlns:soap="{Soap11Namespace}">
              <!-- c -->
              <soap:Header><h:Trace xmlns:h="urn:h">1</h:Trace></soap:Header>
              <soap:Body>
                {GetPermit}
              </soap:Body>
            </soap:Envelope>
            <!-- after the root -->
            """;

        var result = await ReadAsync(xml);

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("""<p:GetPermit xmlns:p="urn:any:namespace"/>""")]
    [InlineData("""<GetPermit xmlns="urn:permits"><PermitId>P-1</PermitId></GetPermit>""")]
    [InlineData("""<GetPermit/>""")]
    [InlineData("""<soap:GetPermit/>""")]
    public async Task OperationIsTheLocalNameWhateverTheNamespace(string operationElement)
    {
        var result = await ReadAsync(Envelope11(operationElement));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task HeaderBeforeBodyIsAllowed()
    {
        var result = await ReadAsync(Envelope11("""<h:Trace xmlns:h="urn:h">1</h:Trace>""", GetPermit));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task OperationElementContentIsNotChecked()
    {
        var operation = """<m:GetPermit xmlns:m="urn:permits">text <![CDATA[data]]><m:A/><m:A/></m:GetPermit>""";

        var result = await ReadAsync(Envelope11(operation));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("<soap:Body/>")]
    [InlineData("<soap:Body></soap:Body>")]
    [InlineData("<soap:Body>  \n\t  </soap:Body>")]
    [InlineData("<soap:Body> <!-- nothing here --> </soap:Body>")]
    [InlineData("<soap:Body><![CDATA[ ]]></soap:Body>")]
    public async Task EmptyBodyIsOperationUnknown(string bodyElement)
    {
        var result = await ReadAsync(RawEnvelope11(bodyElement));

        AssertOutcome(SoapReadOutcome.OperationUnknown, result);
    }

    [Theory]
    [InlineData("<a:GetPermit xmlns:a=\"urn:a\"/><a:DeletePermit xmlns:a=\"urn:a\"/>")]
    [InlineData("<GetPermit/><GetPermit/>")]
    [InlineData("<GetPermit/><!-- c --> <DeletePermit/>")]
    public async Task TwoChildBodyIsOperationUnknown(string body)
    {
        var result = await ReadAsync(Envelope11(body));

        AssertOutcome(SoapReadOutcome.OperationUnknown, result);
    }

    [Theory]
    [InlineData("""<soap:Body xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><GetPermit/></soap:Body>""")]
    [InlineData("""<Foo xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetPermit/></soap:Body></Foo>""")]
    [InlineData("""<GetPermit/>""")]
    public async Task RootThatIsNotAnEnvelopeIsInvalidSoapRequest(string xml)
    {
        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Theory]
    [InlineData("""<Envelope><Body><GetPermit/></Body></Envelope>""")]
    [InlineData("""<s:Envelope xmlns:s="urn:not-soap"><s:Body><GetPermit/></s:Body></s:Envelope>""")]
    [InlineData("""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope"><s:Body><GetPermit/></s:Body></s:Envelope>""")]
    public async Task EnvelopeInNonSoapNamespaceIsInvalidSoapRequest(string xml)
    {
        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Theory]
    // No Body.
    [InlineData("")]
    [InlineData("<soap:Header/>")]
    [InlineData("<Body><GetPermit/></Body>")]
    [InlineData("""<x:Body xmlns:x="urn:x"><GetPermit/></x:Body>""")]
    // Two Bodies, which an upstream could read differently.
    [InlineData("<soap:Body><GetPermit/></soap:Body><soap:Body><DeletePermit/></soap:Body>")]
    // Other elements, or a Header in the wrong place.
    [InlineData("<Extra/><soap:Body><GetPermit/></soap:Body>")]
    [InlineData("<soap:Body><GetPermit/></soap:Body><Extra/>")]
    [InlineData("<soap:Body><GetPermit/></soap:Body><soap:Header/>")]
    [InlineData("<soap:Header/><soap:Header/><soap:Body><GetPermit/></soap:Body>")]
    [InlineData("""<x:Header xmlns:x="urn:x"/><soap:Body><GetPermit/></soap:Body>""")]
    // Text directly inside the Envelope.
    [InlineData("text<soap:Body><GetPermit/></soap:Body>")]
    [InlineData("<soap:Body><GetPermit/></soap:Body><![CDATA[x]]>")]
    public async Task BadEnvelopeContentIsInvalidSoapRequest(string content)
    {
        var result = await ReadAsync(RawEnvelope11(content));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Fact]
    public async Task EmptyEnvelopeElementIsInvalidSoapRequest()
    {
        var result = await ReadAsync($"""<soap:Envelope xmlns:soap="{Soap11Namespace}"/>""");

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Theory]
    [InlineData("hello<GetPermit/>")]
    [InlineData("<GetPermit/>hello")]
    [InlineData("<GetPermit/>&#65;")]
    [InlineData("<![CDATA[GetPermit]]>")]
    [InlineData("<![CDATA[x]]><GetPermit/>")]
    [InlineData(" &#160; <GetPermit/>")]
    [InlineData("text")]
    public async Task TextDirectlyInBodyIsInvalidSoapRequest(string body)
    {
        var result = await ReadAsync(Envelope11(body));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Theory]
    [InlineData("<?pi data?><GetPermit/>")]
    [InlineData("<GetPermit><?pi data?></GetPermit>")]
    public async Task ProcessingInstructionInsideEnvelopeIsInvalidSoapRequest(string body)
    {
        var result = await ReadAsync(Envelope11(body));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    [Fact]
    public async Task ProcessingInstructionInHeaderIsInvalidSoapRequest()
    {
        var result = await ReadAsync(Envelope11("<?pi data?>", GetPermit));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }

    // A structure error outranks an empty Body.
    [Fact]
    public async Task EmptyBodyFollowedByExtraElementIsInvalidSoapRequest()
    {
        var result = await ReadAsync(RawEnvelope11("<soap:Body/><Extra/>"));

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }
}
