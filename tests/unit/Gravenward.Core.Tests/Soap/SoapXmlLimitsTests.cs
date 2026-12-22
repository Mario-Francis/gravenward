using System.Text;
using Gravenward.Core.Soap;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Soap;

// T05: malicious and malformed XML, the depth limit, and the body limit (POL-6, RTE-9).
public sealed class SoapXmlLimitsTests
{
    [Fact]
    public async Task DtdIsInvalidXml()
    {
        var xml = $"""<?xml version="1.0"?><!DOCTYPE soap:Envelope [<!ELEMENT soap:Envelope ANY>]>{Envelope11Body()}""";

        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task ExternalEntityIsInvalidXml()
    {
        var xml = $"""
            <?xml version="1.0"?>
            <!DOCTYPE soap:Envelope [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <soap:Envelope xmlns:soap="{Soap11Namespace}"><soap:Body><m:GetPermit xmlns:m="urn:permits">&xxe;</m:GetPermit></soap:Body></soap:Envelope>
            """;

        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task EntityExpansionIsInvalidXml()
    {
        var xml = $"""
            <?xml version="1.0"?>
            <!DOCTYPE soap:Envelope [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>
            <soap:Envelope xmlns:soap="{Soap11Namespace}"><soap:Body><GetPermit>&b;</GetPermit></soap:Body></soap:Envelope>
            """;

        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task UndeclaredEntityIsInvalidXml()
    {
        var result = await ReadAsync(Envelope11("<GetPermit>&xxe;</GetPermit>"));

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not xml")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPermit/></soap:Body>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPermit></soap:Body></soap:Envelope>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPermit/></soap:Body></soap:Envelope><extra/>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><x:GetPermit/></soap:Body></soap:Envelope>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPermit a=\"1\" a=\"2\"/></soap:Body></soap:Envelope>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPermit>\u0001</GetPermit></soap:Body></soap:Envelope>")]
    public async Task NotWellFormedXmlIsInvalidXml(string xml)
    {
        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    // Envelope is level 1, Body 2, the operation 3; 61 more levels inside the operation reach 64.
    [Fact]
    public async Task NestingOf64LevelsIsAllowed()
    {
        var result = await ReadAsync(Envelope11(Operation(Nested(61))));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task NestingOf65LevelsInBodyIsInvalidXml()
    {
        var result = await ReadAsync(Envelope11(Operation(Nested(62))));

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    // Envelope is level 1, Header 2; 62 levels inside the Header reach 64, 63 reach 65.
    [Fact]
    public async Task NestingOf64LevelsInHeaderIsAllowed()
    {
        var result = await ReadAsync(Envelope11(Nested(62), GetPermit));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task NestingOf65LevelsInHeaderIsInvalidXml()
    {
        var result = await ReadAsync(Envelope11(Nested(63), GetPermit));

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    // The whole document is read, so a problem after the Body still decides the outcome.
    [Fact]
    public async Task NestingOf65LevelsAfterBodyIsInvalidXml()
    {
        var result = await ReadAsync(RawEnvelope11("<soap:Body><GetPermit/></soap:Body>" + Nested(64)));

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task VeryDeepNestingIsInvalidXml()
    {
        var result = await ReadAsync(Envelope11(Operation(Nested(10_000))));

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    // Malformed XML outranks structure problems, however early they appear.
    [Theory]
    [InlineData("<Foo><GetPermit/>")]
    [InlineData("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><Extra/><soap:Body/></soap:Envelope></bad>")]
    public async Task MalformedXmlOutranksBadStructure(string xml)
    {
        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task BodyOverTheLimitIsBodyTooLarge()
    {
        var xml = Envelope11(GetPermit);

        var result = await ReadAsync(xml, maxBodyBytes: Encoding.UTF8.GetByteCount(xml) - 1);

        AssertOutcome(SoapReadOutcome.BodyTooLarge, result);
    }

    [Fact]
    public async Task BodyExactlyAtTheLimitIsAllowed()
    {
        var xml = Envelope11(GetPermit);

        var result = await ReadAsync(xml, maxBodyBytes: Encoding.UTF8.GetByteCount(xml));

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task TrailingWhitespaceOverTheLimitIsBodyTooLarge()
    {
        var envelope = Envelope11(GetPermit);
        var xml = envelope + new string(' ', 10_000);

        var result = await ReadAsync(xml, maxBodyBytes: Encoding.UTF8.GetByteCount(envelope) + 100);

        AssertOutcome(SoapReadOutcome.BodyTooLarge, result);
    }

    // The body limit outranks every other outcome, even when the XML fails early.
    [Theory]
    [InlineData("<!DOCTYPE x []><x/>")]
    [InlineData("not xml")]
    public async Task BodyTooLargeOutranksInvalidXml(string start)
    {
        var xml = start + new string(' ', 10_000);

        var result = await ReadAsync(xml, maxBodyBytes: 1_000);

        AssertOutcome(SoapReadOutcome.BodyTooLarge, result);
    }

    [Fact]
    public async Task BodyTooLargeOutranksDepth()
    {
        var xml = Envelope11(Operation(Nested(100))) + new string(' ', 10_000);

        var result = await ReadAsync(xml, maxBodyBytes: 5_000);

        AssertOutcome(SoapReadOutcome.BodyTooLarge, result);
    }

    [Fact]
    public async Task ZeroLimitWithAnyBodyIsBodyTooLarge()
    {
        var result = await ReadAsync(Envelope11(GetPermit), maxBodyBytes: 0);

        AssertOutcome(SoapReadOutcome.BodyTooLarge, result);
    }

    [Fact]
    public async Task Utf16BodyWithByteOrderMarkIsRead()
    {
        var xml = RawEnvelope11("<soap:Body>" + GetPermit + "</soap:Body>");
        byte[] bytes = [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(xml)];
        await using var body = new MemoryStream(bytes);

        var result = await SoapOperationReader.ReadAsync(
            "POST", Soap11ContentType, null, body, DefaultLimit, TestContext.Current.CancellationToken);

        AssertOperation("GetPermit", SoapVersion.Soap11, result);
    }

    [Fact]
    public async Task Utf8BytesDeclaredAsUtf16AreInvalidXml()
    {
        var xml = Envelope11(GetPermit).Replace("encoding=\"utf-8\"", "encoding=\"utf-16\"", StringComparison.Ordinal);

        var result = await ReadAsync(xml);

        AssertOutcome(SoapReadOutcome.InvalidXml, result);
    }

    [Fact]
    public async Task CancellationPropagates()
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        await cancellation.CancelAsync();
        await using var body = new MemoryStream(Encoding.UTF8.GetBytes(Envelope11(GetPermit)));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => SoapOperationReader.ReadAsync("POST", Soap11ContentType, null, body, DefaultLimit, cancellation.Token));
    }

    // Only malformed XML becomes a result; other failures throw, so the decision engine denies (NFR-2).
    [Fact]
    public async Task StreamFailureIsNotTurnedIntoAResult()
    {
        var body = new MemoryStream(Encoding.UTF8.GetBytes(Envelope11(GetPermit)));
        await body.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => SoapOperationReader.ReadAsync(
                "POST", Soap11ContentType, null, body, DefaultLimit, TestContext.Current.CancellationToken));
    }

    private static string Operation(string content) =>
        """<m:GetPermit xmlns:m="urn:permits">""" + content + "</m:GetPermit>";

    private static string Envelope11Body() =>
        $"""<soap:Envelope xmlns:soap="{Soap11Namespace}"><soap:Body>{GetPermit}</soap:Body></soap:Envelope>""";
}
