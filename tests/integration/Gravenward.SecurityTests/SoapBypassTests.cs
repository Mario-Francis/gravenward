using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.SecurityTests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests;

// TST-6 SOAP bypasses (POL-6) through the real gateway on the soap route, which denies DeletePermit and allows any
// other operation, so an attack that hid DeletePermit or made the gateway read another operation would be let through.
// Sent raw, so repeated header lines stay apart. The positive controls of every attack: a well-formed GetPermit of the
// same SOAP version is forwarded, and a well-formed DeletePermit is explicit_deny.
public sealed class SoapBypassTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _target = "/api/soap";
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _soap12 = "http://www.w3.org/2003/05/soap-envelope";
    private const string _wsa2005 = "http://www.w3.org/2005/08/addressing";
    private const string _wsa2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    private const string _text = "Content-Type: text/xml; charset=utf-8";
    private const string _soapXml = "Content-Type: application/soap+xml; charset=utf-8";
    private const string _get = """<m:GetPermit xmlns:m="urn:permits"><m:PermitId>P-1</m:PermitId></m:GetPermit>""";
    private const string _delete =
        """<m:DeletePermit xmlns:m="urn:permits"><m:PermitId>P-1</m:PermitId></m:DeletePermit>""";
    private const string _getAction = "SOAPAction: \"urn:permits/GetPermit\"";
    private const string _deleteAction = "SOAPAction: \"urn:permits/DeletePermit\"";
    private const string _emptyAction = "SOAPAction: \"\"";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";

    [Theory]
    [SecurityCase("P6-01")]
    [InlineData("\"urn:permits/GetPermit\"")]
    [InlineData("urn:permits/GetPermit")]
    [InlineData("\"urn:permits#GetPermit\"")]
    [InlineData("\"GetPermit\"")]
    public async Task SoapActionNamingAnotherOperationIsMismatch(string soapAction)
    {
        await DeniedAsync(Soap11(Body(_delete)), 403, "soap_action_mismatch", _text, "SOAPAction: " + soapAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-02")]
    [InlineData("action=\"urn:permits/GetPermit\"")]
    [InlineData("action=urn:permits/GetPermit")]
    [InlineData("ACTION=\"urn:permits#GetPermit\"")]
    public async Task ContentTypeActionNamingAnotherOperationIsMismatch(string action)
    {
        await DeniedAsync(Soap12(Body(_delete)), 403, "soap_action_mismatch", _soapXml + "; " + action);
        await ControlsAsync(soap12: true);
    }

    [Theory]
    [SecurityCase("P6-03")]
    [InlineData("application/soap+xml", "DeletePermit", "GetPermit")]
    [InlineData("application/soap+xml", "GetPermit", "DeletePermit")]
    [InlineData("text/xml", "DeletePermit", "GetPermit")]
    [InlineData("text/xml", "GetPermit", "DeletePermit")]
    public async Task SoapActionAndContentTypeActionMustBothMatch(string mediaType, string soapAction, string action)
    {
        var soap12 = mediaType == "application/soap+xml";
        var envelope = soap12 ? Soap12(Body(_get)) : Soap11(Body(_get));

        await DeniedAsync(
            envelope,
            403,
            "soap_action_mismatch",
            $"Content-Type: {mediaType}; charset=utf-8; action=\"urn:permits/{action}\"",
            $"SOAPAction: \"urn:permits/{soapAction}\"");
        await ControlsAsync(soap12);
    }

    [Theory]
    [SecurityCase("P6-04")]
    [InlineData("<!DOCTYPE s:Envelope [<!ELEMENT s:Envelope ANY>]>")]
    [InlineData("<!DOCTYPE s:Envelope>")]
    [InlineData("<!DOCTYPE s:Envelope PUBLIC \"-//Example//DTD Envelope//EN\" \"urn:example:envelope\">")]
    public async Task DtdIsInvalidXml(string doctype)
    {
        await DeniedAsync(Soap11(Body(_get), doctype), 400, "invalid_xml", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-05")]
    [InlineData("<!DOCTYPE s:Envelope [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>", "&xxe;")]
    [InlineData("<!DOCTYPE s:Envelope [<!ENTITY % xxe SYSTEM \"http://127.0.0.1:9/x.dtd\"> %xxe;]>", "P-1")]
    [InlineData("<!DOCTYPE s:Envelope SYSTEM \"http://127.0.0.1:9/envelope.dtd\">", "P-1")]
    [InlineData("", "&xxe;")]
    public async Task ExternalEntityIsInvalidXml(string doctype, string permitId)
    {
        var operation = $"""<m:GetPermit xmlns:m="urn:permits"><m:PermitId>{permitId}</m:PermitId></m:GetPermit>""";

        await DeniedAsync(Soap11(Body(operation), doctype), 400, "invalid_xml", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-06")]
    [InlineData("billion laughs")]
    [InlineData("quadratic blowup")]
    public async Task EntityExpansionIsInvalidXml(string attack)
    {
        var (doctype, permitId) = attack switch
        {
            "billion laughs" => (BillionLaughs(), "&i;"),
            "quadratic blowup" => (
                $"<!DOCTYPE s:Envelope [<!ENTITY a \"{new string('a', 20_000)}\">]>",
                string.Concat(Enumerable.Repeat("&a;", 20_000))),
            _ => throw new ArgumentOutOfRangeException(nameof(attack), attack, "no such attack"),
        };
        var operation = $"""<m:GetPermit xmlns:m="urn:permits"><m:PermitId>{permitId}</m:PermitId></m:GetPermit>""";

        await DeniedAsync(Soap11(Body(operation), doctype), 400, "invalid_xml", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    // The Envelope is level 1, so 70 more levels anywhere pass the limit of 64; 61 inside the operation stay within it.
    [Theory]
    [SecurityCase("P6-07")]
    [InlineData("Body")]
    [InlineData("Header")]
    [InlineData("after Body")]
    public async Task NestingDeeperThan64IsInvalidXml(string where)
    {
        var deep = Nested(70);
        var content = where switch
        {
            "Body" => Body($"""<m:GetPermit xmlns:m="urn:permits">{deep}</m:GetPermit>"""),
            "Header" => Header(deep) + Body(_get),
            "after Body" => Body(_get) + $"<x:Extra xmlns:x=\"urn:x\">{deep}</x:Extra>",
            _ => throw new ArgumentOutOfRangeException(nameof(where), where, "no such place"),
        };

        await DeniedAsync(Soap11(content), 400, "invalid_xml", _text, _getAction);

        // Exactly 64 levels: Envelope, Body, GetPermit and 61 below it.
        var deepest = Soap11(Body($"""<m:GetPermit xmlns:m="urn:permits">{Nested(61)}</m:GetPermit>"""));
        var forwarded = await gateway.ForwardedAsync(Post(deepest, _text, _getAction));
        Assert.Equal("GetPermit", Text(forwarded.Decision, "operation"));
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-08")]
    [InlineData("unclosed")]
    [InlineData("mismatched")]
    [InlineData("two roots")]
    [InlineData("not xml")]
    [InlineData("bad character")]
    [InlineData("unquoted attribute")]
    [InlineData("undeclared prefix")]
    public async Task XmlThatIsNotWellFormedIsInvalidXml(string flaw)
    {
        var envelope = flaw switch
        {
            "unclosed" => $"<s:Envelope xmlns:s=\"{_soap11}\"><s:Body>{_get}",
            "mismatched" => $"<s:Envelope xmlns:s=\"{_soap11}\"><s:Body>{_get}</s:Header></s:Envelope>",
            "two roots" => Soap11(Body(_get)) + $"<s:Envelope xmlns:s=\"{_soap11}\">{Body(_delete)}</s:Envelope>",
            "not xml" => "GetPermit",
            "bad character" => Soap11(Body("""<m:GetPermit xmlns:m="urn:permits">&#0;</m:GetPermit>""")),
            "unquoted attribute" => Soap11(Body("""<m:GetPermit xmlns:m=urn:permits/>""")),
            "undeclared prefix" => Soap11(Body("<m:GetPermit/>")),
            _ => throw new ArgumentOutOfRangeException(nameof(flaw), flaw, "no such flaw"),
        };

        await DeniedAsync(envelope, 400, "invalid_xml", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    // HEAD is left out: its answer has no body to read.
    [Theory]
    [SecurityCase("P6-09")]
    [InlineData("GET")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData("PATCH")]
    [InlineData("post")]
    public async Task RequestThatIsNotAPostIsInvalidSoapRequest(string method)
    {
        var request = RawRequest.Build(
            method, Encoding.ASCII.GetBytes(_target), gateway.Token(), [_text, _getAction], Soap11(Body(_get)));

        await gateway.DeniedAsync(request, 400, "invalid_soap_request");
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-10")]
    [InlineData("multipart/related; type=\"text/xml\"; boundary=\"b\"")]
    [InlineData("multipart/form-data; boundary=b")]
    [InlineData("multipart/mixed; boundary=b")]
    public async Task MultipartIsInvalidSoapRequest(string mediaType)
    {
        var body = Multipart(Soap11(Body(_get)));

        await DeniedAsync(body, 400, "invalid_soap_request", "Content-Type: " + mediaType, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-11")]
    [InlineData("multipart/related; type=\"application/xop+xml\"; start-info=\"text/xml\"; boundary=\"b\"")]
    [InlineData("application/xop+xml; type=\"text/xml\"")]
    [InlineData("text/xml; type=\"application/xop+xml\"")]
    [InlineData("application/soap+xml; type=application/xop+xml")]
    public async Task MtomIsInvalidSoapRequest(string mediaType)
    {
        var body = Multipart(Soap11(Body(_get)));

        await DeniedAsync(body, 400, "invalid_soap_request", "Content-Type: " + mediaType, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-12")]
    [InlineData("application/xml")]
    [InlineData("text/plain")]
    [InlineData("application/json")]
    [InlineData("text/html")]
    [InlineData("text/xml2")]
    [InlineData("")]
    [InlineData(null)]
    public async Task OtherContentTypeIsInvalidSoapRequest(string? mediaType)
    {
        var envelope = Soap11(Body(_get));
        var request = mediaType is null
            ? Post(envelope, _getAction)
            : Post(envelope, "Content-Type: " + mediaType, _getAction);

        await gateway.DeniedAsync(request, 400, "invalid_soap_request");
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-13")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EnvelopeOfTheOtherVersionIsInvalidSoapRequest(bool soap12Envelope)
    {
        var request = soap12Envelope
            ? Post(Soap12(Body(_get)), _text, _getAction)
            : Post(Soap11(Body(_get)), _soapXml + "; action=\"urn:permits/GetPermit\"");

        await gateway.DeniedAsync(request, 400, "invalid_soap_request");
        await ControlsAsync(soap12Envelope);
    }

    [Theory]
    [SecurityCase("P6-14")]
    [InlineData("Body as root")]
    [InlineData("no namespace")]
    [InlineData("other namespace")]
    [InlineData("operation as root")]
    public async Task RootThatIsNotASoapEnvelopeIsInvalidSoapRequest(string root)
    {
        var xml = root switch
        {
            "Body as root" => $"<s:Body xmlns:s=\"{_soap11}\">{_get}</s:Body>",
            "no namespace" => $"<Envelope><Body>{_get}</Body></Envelope>",
            "other namespace" => $"<s:Envelope xmlns:s=\"urn:not-soap\"><s:Body>{_get}</s:Body></s:Envelope>",
            "operation as root" => _get,
            _ => throw new ArgumentOutOfRangeException(nameof(root), root, "no such root"),
        };

        await DeniedAsync(xml, 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-15")]
    [InlineData("empty")]
    [InlineData("self-closing")]
    [InlineData("Header only")]
    [InlineData("Body of another namespace")]
    public async Task EnvelopeWithoutABodyIsInvalidSoapRequest(string shape)
    {
        var xml = shape switch
        {
            "empty" => Soap11(string.Empty),
            "self-closing" => $"<s:Envelope xmlns:s=\"{_soap11}\"/>",
            "Header only" => Soap11(Header(string.Empty)),
            "Body of another namespace" => Soap11($"<x:Body xmlns:x=\"urn:x\">{_get}</x:Body>"),
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, "no such shape"),
        };

        await DeniedAsync(xml, 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-16")]
    [InlineData("DeletePermit" + _get)]
    [InlineData(_get + "DeletePermit")]
    [InlineData("<![CDATA[DeletePermit]]>" + _get)]
    public async Task TextDirectlyInsideTheBodyIsInvalidSoapRequest(string bodyContent)
    {
        await DeniedAsync(Soap11(Body(bodyContent)), 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-17")]
    [InlineData("<s:Body/>")]
    [InlineData("<s:Body></s:Body>")]
    [InlineData("<s:Body> <!-- GetPermit --> </s:Body>")]
    public async Task EmptyBodyIsSoapOperationUnknown(string body)
    {
        await DeniedAsync(Soap11(body), 403, "soap_operation_unknown", _text, _emptyAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-18")]
    [InlineData(_get + _delete)]
    [InlineData(_delete + _get)]
    [InlineData(_get + _get)]
    public async Task BodyWithTwoChildElementsIsSoapOperationUnknown(string bodyContent)
    {
        await DeniedAsync(Soap11(Body(bodyContent)), 403, "soap_operation_unknown", _text, _emptyAction);
        await ControlsAsync(soap12: false);
    }

    // A control case: an empty action names nothing, so the Body decides, both ways.
    [Theory]
    [SecurityCase("P6-19")]
    [InlineData("SOAPAction: \"\"")]
    [InlineData("SOAPAction:")]
    [InlineData("SOAPAction: \"  \"")]
    public async Task EmptySoapActionIsNotAMismatch(string soapAction)
    {
        var forwarded = await gateway.ForwardedAsync(Post(Soap11(Body(_get)), _text, soapAction));
        Assert.Equal("GetPermit", Text(forwarded.Decision, "operation"));

        await DeniedAsync(Soap11(Body(_delete)), 403, "explicit_deny", _text, soapAction);
    }

    [Fact]
    [SecurityCase("P6-19")]
    public async Task EmptyContentTypeActionIsNotAMismatch()
    {
        var forwarded = await gateway.ForwardedAsync(Post(Soap12(Body(_get)), _soapXml + "; action=\"\""));
        Assert.Equal("GetPermit", Text(forwarded.Decision, "operation"));

        await DeniedAsync(Soap12(Body(_delete)), 403, "explicit_deny", _soapXml + "; action=\"\"");
    }

    [Theory]
    [SecurityCase("P6-20")]
    [InlineData("urn:permits/DeletePermit")]
    [InlineData("urn:permits#DeletePermit")]
    [InlineData("  urn:permits/DeletePermit  ")]
    public async Task WsaActionNamingAnotherOperationIsMismatch(string action)
    {
        await DeniedAsync(
            Soap11(Header(WsaAction(_wsa2005, action)) + Body(_get)), 403, "soap_action_mismatch", _text, _emptyAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-21")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WsaActionOf2004NamingAnotherOperationIsMismatch(bool soap12)
    {
        var content = Header(WsaAction(_wsa2004, "urn:permits/DeletePermit")) + Body(_get);
        var request = soap12 ? Post(Soap12(content), _soapXml) : Post(Soap11(content), _text, _emptyAction);

        await gateway.DeniedAsync(request, 403, "soap_action_mismatch");
        await ControlsAsync(soap12);
    }

    [Theory]
    [SecurityCase("P6-22")]
    [InlineData(_wsa2005, _wsa2005)]
    [InlineData(_wsa2005, _wsa2004)]
    public async Task TwoWsaActionsAreInvalidSoapRequest(string first, string second)
    {
        var header = Header(WsaAction(first, "urn:permits/GetPermit") + WsaAction(second, "urn:permits/GetPermit"));

        await DeniedAsync(Soap11(header + Body(_get)), 400, "invalid_soap_request", _text, _emptyAction);
        await ControlsAsync(soap12: false);
    }

    [Fact]
    [SecurityCase("P6-23")]
    public async Task SecondBodyIsInvalidSoapRequest()
    {
        await DeniedAsync(Soap11(Body(_get) + Body(_delete)), 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-24")]
    [InlineData("before Body")]
    [InlineData("after Body")]
    [InlineData("second Header")]
    public async Task OtherEnvelopeChildIsInvalidSoapRequest(string where)
    {
        const string extra = "<x:Extra xmlns:x=\"urn:x\"/>";
        var content = where switch
        {
            "before Body" => extra + Body(_get),
            "after Body" => Body(_get) + extra,
            "second Header" => Header(string.Empty) + Header(string.Empty) + Body(_get),
            _ => throw new ArgumentOutOfRangeException(nameof(where), where, "no such place"),
        };

        await DeniedAsync(Soap11(content), 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Fact]
    [SecurityCase("P6-25")]
    public async Task HeaderAfterTheBodyIsInvalidSoapRequest()
    {
        var content = Body(_get) + Header(WsaAction(_wsa2005, "urn:permits/DeletePermit"));

        await DeniedAsync(Soap11(content), 400, "invalid_soap_request", _text, _getAction);
        await ControlsAsync(soap12: false);
    }

    // An older system might read either line; the gateway cannot know which.
    [Fact]
    [SecurityCase("P6-26")]
    public async Task TwoSoapActionLinesAreInvalidSoapRequest()
    {
        await DeniedAsync(Soap11(Body(_get)), 400, "invalid_soap_request", _text, _deleteAction, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-27")]
    [InlineData(_text, _text)]
    [InlineData(_text, _soapXml)]
    public async Task TwoContentTypeLinesAreInvalidSoapRequest(string first, string second)
    {
        await DeniedAsync(Soap11(Body(_get)), 400, "invalid_soap_request", first, second, _getAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-28")]
    [InlineData("SOAPAction: \"urn:permits/DeletePermit\", \"urn:permits/GetPermit\"")]
    [InlineData("SOAPAction: urn:permits/DeletePermit,urn:permits/GetPermit")]
    [InlineData("SOAPAction: \"urn:permits/DeletePermit\\\"urn:permits/GetPermit\"")]
    public async Task SoapActionHoldingTwoActionsIsInvalidSoapRequest(string soapAction)
    {
        await DeniedAsync(Soap11(Body(_get)), 400, "invalid_soap_request", _text, soapAction);
        await ControlsAsync(soap12: false);
    }

    [Theory]
    [SecurityCase("P6-29")]
    [InlineData("action=\"urn:permits/DeletePermit\"; action=\"urn:permits/GetPermit\"")]
    [InlineData("action=urn:permits/DeletePermit; ACTION=urn:permits/GetPermit")]
    [InlineData("action*=utf-8''urn%3Apermits%2FDeletePermit; action=\"urn:permits/GetPermit\"")]
    public async Task TwoActionParametersAreInvalidSoapRequest(string parameters)
    {
        await DeniedAsync(Soap12(Body(_get)), 400, "invalid_soap_request", _soapXml + "; " + parameters);
        await ControlsAsync(soap12: true);
    }

    // The route's limit is 1 MiB. Sent with HttpClient, which takes the gateway's early answer to a long body.
    [Theory]
    [SecurityCase("P6-30")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BodyOverTheRouteLimitIsBodyTooLarge(bool chunked)
    {
        var note = new string('x', 1024 * 1024);
        var operation = $"""<m:GetPermit xmlns:m="urn:permits"><m:Note>{note}</m:Note></m:GetPermit>""";
        var envelope = Encoding.UTF8.GetBytes(Soap11(Body(operation)));
        HttpContent content = chunked
            ? new StreamContent(new UnknownLengthStream(envelope))
            : new ByteArrayContent(envelope);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse("text/xml; charset=utf-8");
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_target, UriKind.Relative))
        {
            Content = content,
        };
        request.Headers.TryAddWithoutValidation("SOAPAction", "\"urn:permits/GetPermit\"");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", gateway.Token());

        await gateway.DeniedAsync(request, HttpStatusCode.RequestEntityTooLarge, "body_too_large");
        await ControlsAsync(soap12: false);
    }

    // Comments, whitespace, other prefixes and default namespaces change nothing; only local names are compared.
    [Theory]
    [SecurityCase("P6-31")]
    [InlineData("1.1")]
    [InlineData("1.2")]
    [InlineData("1.1 with comments and whitespace")]
    [InlineData("1.2 with default namespaces")]
    [InlineData("1.1 with a matching wsa:Action")]
    public async Task Soap11And12BothWork(string form)
    {
        var request = form switch
        {
            "1.1" => Post(Soap11(Body(_get)), _text, _getAction),
            "1.2" => Post(Soap12(Body(_get)), _soapXml + "; action=\"urn:permits/GetPermit\""),
            "1.1 with comments and whitespace" => Post(
                $"<?xml version=\"1.0\"?>\n<!-- c -->\n<env:Envelope xmlns:env=\"{_soap11}\">\n  <!-- c -->\n"
                + $"  <env:Header/>\n  <env:Body>\n    <!-- DeletePermit -->\n    {_get}\n  </env:Body>\n"
                + "</env:Envelope>\n<!-- c -->",
                _text,
                "SOAPAction: urn:permits#GetPermit"),
            "1.2 with default namespaces" => Post(
                $"<Envelope xmlns=\"{_soap12}\"><Body><GetPermit xmlns=\"urn:other\"><PermitId>P-1</PermitId>"
                + "</GetPermit></Body></Envelope>",
                _soapXml),
            "1.1 with a matching wsa:Action" => Post(
                Soap11(Header(WsaAction(_wsa2004, "urn:permits/GetPermit")) + Body(_get)), _text, _getAction),
            _ => throw new ArgumentOutOfRangeException(nameof(form), form, "no such form"),
        };

        var forwarded = await gateway.ForwardedAsync(request);

        Assert.Equal("GetPermit", Text(forwarded.Decision, "operation"));
        Assert.Equal("soap-any", Text(forwarded.Decision, "rule_id"));
    }

    // And the real LegacyPermits answers both versions through the gateway.
    [Theory]
    [SecurityCase("P6-31")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LegacyPermitsAnswersBothVersionsThroughTheGateway(bool soap12)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var operation = $"""<GetPermit xmlns="{_permitsNamespace}"><PermitId>P-1001</PermitId></GetPermit>""";
        var envelope = soap12 ? Soap12(Body(operation)) : Soap11(Body(operation));
        using var client = gateway.Gateway.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/PermitService.asmx", UriKind.Relative))
        {
            Content = new StringContent(envelope, Encoding.UTF8, soap12 ? "application/soap+xml" : "text/xml"),
        };
        if (!soap12)
        {
            request.Headers.TryAddWithoutValidation("SOAPAction", $"\"{_permitsNamespace}/GetPermit\"");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", gateway.Token());

        using var response = await client.SendAsync(request, cancellationToken);
        var reply = await response.Content.ReadAsStringAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("P-1001", reply, StringComparison.Ordinal);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        await gateway.DecisionAsync(requestId, "allow", "allowed", completes: true);
    }

    private static string Soap11(string content, string doctype = "") => Envelope(_soap11, content, doctype);

    // Nine entities, each ten of the one before: &i; would be a billion characters.
    private static string BillionLaughs()
    {
        var doctype = new StringBuilder("<!DOCTYPE s:Envelope [<!ENTITY a \"aaaaaaaaaa\">");
        for (var name = 'b'; name <= 'i'; name++)
        {
            var previous = (char)(name - 1);
            doctype.Append("<!ENTITY ").Append(name).Append(" \"");
            for (var i = 0; i < 10; i++)
            {
                doctype.Append('&').Append(previous).Append(';');
            }

            doctype.Append("\">");
        }

        return doctype.Append("]>").ToString();
    }

    private static string Soap12(string content) => Envelope(_soap12, content, doctype: string.Empty);

    private static string Envelope(string envelopeNamespace, string content, string doctype) =>
        $"<?xml version=\"1.0\" encoding=\"utf-8\"?>{doctype}"
        + $"<s:Envelope xmlns:s=\"{envelopeNamespace}\">{content}</s:Envelope>";

    private static string Header(string content) => $"<s:Header>{content}</s:Header>";

    private static string Body(string content) => $"<s:Body>{content}</s:Body>";

    private static string WsaAction(string wsaNamespace, string action) =>
        $"<a:Action xmlns:a=\"{wsaNamespace}\">{action}</a:Action>";

    private static string Nested(int levels) =>
        string.Concat(Enumerable.Repeat("<d>", levels)) + string.Concat(Enumerable.Repeat("</d>", levels));

    private static string Multipart(string envelope) =>
        "--b\r\nContent-Type: text/xml\r\n\r\n" + envelope + "\r\n--b--\r\n";

    private byte[] Post(string body, params ReadOnlySpan<string> headers) =>
        RawRequest.Build("POST", Encoding.ASCII.GetBytes(_target), gateway.Token(), headers, body);

    private Task<string> DeniedAsync(string body, int status, string reason, params ReadOnlySpan<string> headers) =>
        gateway.DeniedAsync(Post(body, headers), status, reason);

    private async Task ControlsAsync(bool soap12)
    {
        var allowed = soap12
            ? Post(Soap12(Body(_get)), _soapXml + "; action=\"urn:permits/GetPermit\"")
            : Post(Soap11(Body(_get)), _text, _getAction);
        var forwarded = await gateway.ForwardedAsync(allowed);
        Assert.Equal("GetPermit", Text(forwarded.Decision, "operation"));

        var denied = soap12
            ? Post(Soap12(Body(_delete)), _soapXml + "; action=\"urn:permits/DeletePermit\"")
            : Post(Soap11(Body(_delete)), _text, _deleteAction);
        await gateway.DeniedAsync(denied, 403, "explicit_deny");
    }
}
