using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.Mvc.Testing;

namespace LegacyPermits.Tests;

public sealed class PermitServiceTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task Soap11GetPermitReturnsPermit()
    {
        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.GetPermit("P-1001")));

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("text/xml", reply.ContentType?.MediaType);
        Assert.Equal("utf-8", reply.ContentType?.CharSet);
        var xml = reply.Xml();
        Assert.Equal(Soap.Soap11Namespace, xml.Root?.Name.NamespaceName);
        Assert.Equal("P-1001", Soap.Value(xml, "PermitId"));
        Assert.Equal("Test Applicant One", Soap.Value(xml, "ApplicantName"));
        Assert.Equal("100 Example Street", Soap.Value(xml, "Address"));
    }

    [Fact]
    public async Task Soap12GetPermitRepliesWithSoap12MediaType()
    {
        var contentType = Soap.Soap12ContentType + "; action=\"" + Soap.ServiceNamespace + "/GetPermit\"";

        var reply = await PostAsync(contentType, Soap.Envelope12(Soap.GetPermit("P-1002")));

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("application/soap+xml", reply.ContentType?.MediaType);
        Assert.Equal("utf-8", reply.ContentType?.CharSet);
        var xml = reply.Xml();
        Assert.Equal(Soap.Soap12Namespace, xml.Root?.Name.NamespaceName);
        Assert.Equal("Test Applicant Two", Soap.Value(xml, "ApplicantName"));
    }

    [Fact]
    public async Task ListPermitsIncludesSeededPermits()
    {
        var operation = $"""<ListPermits xmlns="{Soap.ServiceNamespace}" />""";

        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(operation));

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        var ids = reply.Xml().Descendants(Soap.Service + "Permit").Select(p => p.Element(Soap.Service + "PermitId")?.Value).ToList();
        Assert.Contains("P-1001", ids);
        Assert.Contains("P-1002", ids);
        Assert.Contains("P-1003", ids);
    }

    [Fact]
    public async Task SubmitPermitThenGetPermitStatusReturnsSubmitted()
    {
        var permitId = await SubmitAsync("Test Applicant Submit");

        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.GetPermitStatus(permitId)));

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("Submitted", Soap.Value(reply.Xml(), "Status"));
    }

    [Fact]
    public async Task DeletePermitRemovesPermit()
    {
        var permitId = await SubmitAsync("Test Applicant Delete");

        var deleted = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.DeletePermit(permitId)));
        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);
        Assert.Equal("true", Soap.Value(deleted.Xml(), "Deleted"));

        var status = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.GetPermitStatus(permitId)));
        Assert.Equal(HttpStatusCode.InternalServerError, status.StatusCode);
        Assert.Equal("soap:Client", status.Xml().Descendants("faultcode").Single().Value);

        var deletedAgain = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.DeletePermit(permitId)));
        Assert.Equal(HttpStatusCode.OK, deletedAgain.StatusCode);
        Assert.Equal("false", Soap.Value(deletedAgain.Xml(), "Deleted"));
    }

    [Fact]
    public async Task SoapActionHeaderIsIgnored()
    {
        // This service has no access control: the Body decides. Catching the mismatch is the gateway's job (POL-6).
        var permitId = await SubmitAsync("Test Applicant Mismatch");
        var soapAction = "\"" + Soap.ServiceNamespace + "/GetPermit\"";

        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.DeletePermit(permitId)), soapAction);

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("true", Soap.Value(reply.Xml(), "Deleted"));
    }

    [Fact]
    public async Task UnknownOperationGivesSoap11ClientFault()
    {
        var operation = $"""<FlyToMoon xmlns="{Soap.ServiceNamespace}" />""";

        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(operation));

        Assert.Equal(HttpStatusCode.InternalServerError, reply.StatusCode);
        Assert.Equal("text/xml", reply.ContentType?.MediaType);
        Assert.Equal("soap:Client", reply.Xml().Descendants("faultcode").Single().Value);
    }

    [Fact]
    public async Task UnknownOperationGivesSoap12SenderFault()
    {
        var operation = $"""<FlyToMoon xmlns="{Soap.ServiceNamespace}" />""";

        var reply = await PostAsync(Soap.Soap12ContentType, Soap.Envelope12(operation));

        Assert.Equal(HttpStatusCode.BadRequest, reply.StatusCode);
        Assert.Equal("application/soap+xml", reply.ContentType?.MediaType);
        var xml = reply.Xml();
        Assert.Equal("soap:Sender", xml.Descendants(Soap.Soap12 + "Value").Single().Value);
        Assert.False(string.IsNullOrEmpty(xml.Descendants(Soap.Soap12 + "Text").Single().Value));
    }

    [Fact]
    public async Task DtdPayloadIsRejectedWithClientFault()
    {
        var xml =
            $"""<?xml version="1.0" encoding="utf-8"?><!DOCTYPE soap:Envelope [<!ENTITY probe "expanded">]><soap:Envelope xmlns:soap="{Soap.Soap11Namespace}"><soap:Body><GetPermit xmlns="{Soap.ServiceNamespace}"><PermitId>&probe;</PermitId></GetPermit></soap:Body></soap:Envelope>""";

        var reply = await PostAsync(Soap.Soap11ContentType, xml);

        Assert.Equal(HttpStatusCode.InternalServerError, reply.StatusCode);
        Assert.Equal("soap:Client", reply.Xml().Descendants("faultcode").Single().Value);
        Assert.DoesNotContain("expanded", reply.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EmptyBodyGivesClientFault()
    {
        var reply = await PostAsync(Soap.Soap11ContentType, string.Empty);

        Assert.Equal(HttpStatusCode.InternalServerError, reply.StatusCode);
        Assert.Equal("soap:Client", reply.Xml().Descendants("faultcode").Single().Value);
    }

    [Fact]
    public async Task EnvelopeVersionMismatchGivesFault()
    {
        // Content-Type says SOAP 1.1, the envelope is SOAP 1.2: the fault comes back as SOAP 1.1.
        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope12(Soap.GetPermit("P-1001")));

        Assert.Equal(HttpStatusCode.InternalServerError, reply.StatusCode);
        Assert.Equal("text/xml", reply.ContentType?.MediaType);
        Assert.Equal("soap:Client", reply.Xml().Descendants("faultcode").Single().Value);
    }

    [Fact]
    public async Task GetRequestGives405()
    {
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(Soap.Endpoint, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    [Fact]
    public async Task WrongContentTypeGives415()
    {
        var reply = await PostAsync("application/json", """{"operation":"GetPermit"}""");

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, reply.StatusCode);
    }

    private async Task<string> SubmitAsync(string applicantName)
    {
        var reply = await PostAsync(Soap.Soap11ContentType, Soap.Envelope11(Soap.SubmitPermit(applicantName)));
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        var xml = reply.Xml();
        Assert.Equal("Submitted", Soap.Value(xml, "Status"));
        return Soap.Value(xml, "PermitId");
    }

    private async Task<SoapReply> PostAsync(string contentType, string body, string? soapAction = null)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = factory.CreateClient();
        var content = new StringContent(body, Encoding.UTF8);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);

        // Disposing the request also disposes its content.
        using var request = new HttpRequestMessage(HttpMethod.Post, Soap.Endpoint) { Content = content };
        if (soapAction is not null)
        {
            Assert.True(request.Headers.TryAddWithoutValidation("SOAPAction", soapAction));
        }

        using var response = await client.SendAsync(request, cancellationToken);
        var text = await response.Content.ReadAsStringAsync(cancellationToken);
        return new SoapReply(response.StatusCode, response.Content.Headers.ContentType, text);
    }

    private sealed record SoapReply(HttpStatusCode StatusCode, MediaTypeHeaderValue? ContentType, string Body)
    {
        public XDocument Xml() => XDocument.Parse(Body);
    }
}
