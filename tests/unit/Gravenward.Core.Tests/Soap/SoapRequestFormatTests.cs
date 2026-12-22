using Gravenward.Core.Soap;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Soap;

// T05: method and Content-Type checks, made before the body is read (POL-6).
public sealed class SoapRequestFormatTests
{
    [Fact]
    public async Task Soap11Works()
    {
        var result = await ReadAsync(Envelope11(GetPermit), Soap11ContentType);

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task Soap12Works()
    {
        var result = await ReadAsync(Envelope12(GetPermit), Soap12ContentType);

        AssertOperation("GetPermit", SoapVersion.Soap12, result);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("post")]
    [InlineData("Post")]
    [InlineData("PUT")]
    [InlineData(" POST")]
    [InlineData("")]
    public async Task NonPostIsInvalidSoapRequest(string method)
    {
        var result = await ReadAsync(Envelope11(GetPermit), method: method);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Null(result.Version);
    }

    [Theory]
    [InlineData("multipart/related; type=\"application/xop+xml\"; start=\"<root>\"; start-info=\"text/xml\"")]
    [InlineData("multipart/related; type=\"text/xml\"")]
    [InlineData("multipart/form-data; boundary=x")]
    [InlineData("application/xop+xml; charset=utf-8; type=\"text/xml\"")]
    [InlineData("text/xml; type=\"application/xop+xml\"")]
    [InlineData("application/soap+xml; type=APPLICATION/XOP+XML")]
    public async Task MultipartAndMtomAreInvalidSoapRequest(string contentType)
    {
        var result = await ReadAsync(Envelope11(GetPermit), contentType);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Null(result.Version);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("application/json")]
    [InlineData("application/xml")]
    [InlineData("text/plain")]
    [InlineData("text/xml2")]
    [InlineData("text/xml+soap")]
    [InlineData("text")]
    public async Task OtherContentTypeIsInvalidSoapRequest(string? contentType)
    {
        var result = await ReadAsync(Envelope11(GetPermit), contentType);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Null(result.Version);
    }

    // A parameter that cannot be parsed could hide an action parameter, so it is rejected.
    [Theory]
    [InlineData("text/xml; charset")]
    [InlineData("text/xml; =utf-8")]
    [InlineData("text/xml; action=\"GetPermit")]
    [InlineData("text/xml; action=\"GetPermit\" x")]
    [InlineData("text/xml; action=\"GetPermit\\")]
    [InlineData("text/xml; action*=UTF-8''urn%3Ax%2FDeletePermit")]
    [InlineData("application/soap+xml; action*0=DeletePermit")]
    [InlineData("text/xml; type*=application/xop+xml")]
    public async Task UnparsableContentTypeParameterIsInvalidSoapRequest(string contentType)
    {
        var result = await ReadAsync(Envelope11(GetPermit), contentType);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Null(result.Version);
    }

    [Theory]
    [InlineData("text/xml")]
    [InlineData("TEXT/XML")]
    [InlineData(" text/xml ; charset=utf-8")]
    [InlineData("text/xml;")]
    [InlineData("text/xml; ; charset=utf-8")]
    [InlineData("text/xml; charset=\"utf-8\"")]
    public async Task Soap11ContentTypeVariantsAreAccepted(string contentType)
    {
        var result = await ReadAsync(Envelope11(GetPermit), contentType);

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Theory]
    [InlineData("application/soap+xml")]
    [InlineData("Application/SOAP+XML; charset=utf-8")]
    public async Task Soap12ContentTypeVariantsAreAccepted(string contentType)
    {
        var result = await ReadAsync(Envelope12(GetPermit), contentType);

        AssertOperation("GetPermit", SoapVersion.Soap12, result);
    }

    [Fact]
    public async Task Soap12EnvelopeSentAsTextXmlIsInvalidSoapRequest()
    {
        var result = await ReadAsync(Envelope12(GetPermit), Soap11ContentType);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Equal(SoapVersion.Soap11, result.Version);
    }

    [Fact]
    public async Task Soap11EnvelopeSentAsSoapXmlIsInvalidSoapRequest()
    {
        var result = await ReadAsync(Envelope11(GetPermit), Soap12ContentType);

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
        Assert.Equal(SoapVersion.Soap12, result.Version);
    }

    // The method is checked before the body, so a hostile body does not change the answer.
    [Fact]
    public async Task GetWithDtdBodyIsInvalidSoapRequest()
    {
        var xml = """<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>""";

        var result = await ReadAsync(xml, method: "GET");

        AssertOutcome(SoapReadOutcome.InvalidSoapRequest, result);
    }
}
