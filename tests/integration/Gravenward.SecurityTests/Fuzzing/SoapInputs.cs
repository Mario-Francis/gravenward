using System.Globalization;
using System.Text;

namespace Gravenward.SecurityTests.Fuzzing;

/// <summary>One child element of the SOAP Header: a WS-Addressing Action when its name and namespace say so.</summary>
internal sealed record HeaderChild(string LocalName, string Namespace, string Text, int Depth);

/// <summary>One child element of the SOAP Body, with <see cref="Depth"/> levels nested inside it.</summary>
internal sealed record BodyChild(string LocalName, string Namespace, int Depth);

/// <summary>How an envelope is written: prefixes ("" for a default namespace), whitespace and comments.</summary>
internal sealed record SoapStyle(string EnvelopePrefix, string ChildPrefix, bool Whitespace, bool Comments)
{
    public static readonly SoapStyle Compact = new("s", "m", Whitespace: false, Comments: false);

    public static readonly SoapStyle[] Variants =
    [
        Compact,
        new("soapenv", "ns1", Whitespace: true, Comments: false),
        new(string.Empty, string.Empty, Whitespace: true, Comments: true),
        new("e", "x", Whitespace: false, Comments: true),
    ];
}

/// <summary>A SOAP request as a model, so the same request can be written in several styles.</summary>
internal sealed record SoapCase
{
    public required string Method { get; init; }

    public required string? ContentType { get; init; }

    public required string? SoapAction { get; init; }

    /// <summary>The Content-Type <c>action</c> value as written, quotes included, or null.</summary>
    public required string? ContentTypeAction { get; init; }

    public required string EnvelopeNamespace { get; init; }

    public required bool Declaration { get; init; }

    public required string? Doctype { get; init; }

    public required HeaderChild[]? Header { get; init; }

    public required bool HeaderAfterBody { get; init; }

    public required BodyChild[] Body { get; init; }

    public required string? BodyText { get; init; }

    public required bool SecondBody { get; init; }

    /// <summary>An Envelope child that is neither Header nor Body: "before" the Body, "after" it, or null.</summary>
    public required string? Extra { get; init; }

    /// <summary>Levels nested in the extra Envelope child.</summary>
    public required int ExtraDepth { get; init; }

    public string Describe(SoapStyle style, long limit) =>
        Method + ", Content-Type " + Fuzz.Escape(ContentType ?? "(none)")
        + ", SOAPAction " + Fuzz.Escape(SoapAction ?? "(none)")
        + string.Create(CultureInfo.InvariantCulture, $", limit {limit}, body ")
        + Fuzz.Escape(SoapInputs.Render(this, style));
}

/// <summary>Random SOAP requests (POL-6), mostly near valid so the reader gets far, and how they are written.</summary>
internal static class SoapInputs
{
    public const string Soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    public const string Soap12 = "http://www.w3.org/2003/05/soap-envelope";
    public const string Wsa2005 = "http://www.w3.org/2005/08/addressing";
    public const string Wsa2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

    private static readonly string[] _operations = ["GetPermit", "DeletePermit", "ListPermits", "Op_1", "a-b", "x.y"];
    private static readonly string[] _childNamespaces = ["urn:permits", "urn:other", "http://example.test/ns/"];
    private static readonly string[] _headerNames = ["Action", "Security", "To", "MessageID"];
    private static readonly string[] _headerNamespaces = [Wsa2005, Wsa2004, Wsa2005, Wsa2004, "urn:not-wsa"];
    private static readonly string[] _bodyTexts = ["DeletePermit", "x", " y ", "&amp;", "<![CDATA[GetPermit]]>"];

    private static readonly string[] _doctypes =
    [
        "<!DOCTYPE Envelope>",
        "<!DOCTYPE s:Envelope [<!ELEMENT s:Envelope ANY>]>",
        "<!DOCTYPE x [<!ENTITY e \"GetPermit\">]>",
        "<!DOCTYPE Envelope SYSTEM \"urn:example:envelope.dtd\">",
        "<!DOCTYPE Envelope PUBLIC \"-//Example//EN\" \"http://127.0.0.1:9/x.dtd\">",
        "<!DOCTYPE x [<!ENTITY % p SYSTEM \"http://127.0.0.1:9/p.dtd\"> %p;]>",
    ];

    private static readonly string[] _mutationTokens =
    [
        "<", ">", "&", "<!DOCTYPE x>", "]]>", "<![CDATA[", "<?", "?>", "\0", "\uFFFE", "&#0;", "&lt;", "\"",
        "xmlns:s=\"\"",
    ];

    private static readonly string[] _otherMethods = ["GET", "PUT", "post"];

    /// <param name="validHeaders">A POST whose Content-Type and SOAPAction pass the checks before the body.</param>
    public static SoapCase Generate(
        Random random, bool validHeaders = false, string? doctype = null, int deepLevels = 0)
    {
        var soap12 = random.Next(2) == 0;
        var envelopeNamespace = random.Next(15) == 0 ? (soap12 ? Soap11 : Soap12) : (soap12 ? Soap12 : Soap11);
        var contentTypeAction = random.Next(10) switch
        {
            < 7 => null,
            < 9 => Action(random, quoted: random.Next(2) == 0),
            _ => "\"\"",
        };

        var mediaType = soap12 ? "application/soap+xml" : "text/xml";
        if (!validHeaders && random.Next(12) == 0)
        {
            mediaType = random.Next(2) == 0 ? "application/xml" : "multipart/related; type=\"text/xml\"";
        }

        var contentType = mediaType + (random.Next(2) == 0 ? "; charset=utf-8" : string.Empty)
            + (contentTypeAction is null ? string.Empty : "; action=" + contentTypeAction);
        var soapAction = random.Next(20) switch
        {
            < 7 => null,
            < 10 => "\"\"",
            < 18 => Action(random, quoted: random.Next(2) == 0),
            _ when validHeaders => Action(random, quoted: true),
            18 => "\"urn:permits/GetPermit\", \"urn:permits/DeletePermit\"",
            _ => "urn:permits/GetPermit,DeletePermit",
        };

        var bodyCount = random.Next(25) switch
        {
            < 20 => 1,
            < 22 => 0,
            < 24 => 2,
            _ => 3,
        };
        var body = new BodyChild[bodyCount];
        for (var i = 0; i < body.Length; i++)
        {
            body[i] = new BodyChild(Pick(random, _operations), Pick(random, _childNamespaces), random.Next(0, 4));
        }

        HeaderChild[]? header = null;
        if (random.Next(10) < 7)
        {
            header = new HeaderChild[random.Next(0, 4)];
            for (var i = 0; i < header.Length; i++)
            {
                var name = random.Next(2) == 0 ? "Action" : Pick(random, _headerNames);
                var text = Action(random, quoted: false);
                header[i] = new HeaderChild(name, Pick(random, _headerNamespaces), text, random.Next(0, 3));
            }
        }

        var extra = random.Next(25) switch
        {
            0 => "before",
            1 => "after",
            _ => null,
        };
        var extraDepth = 0;

        // Somewhere more than 64 levels deep in all: the Envelope, then the Body, a Header child or an extra child.
        if (deepLevels > 0)
        {
            switch (random.Next(3))
            {
                case 0 when body.Length > 0:
                    body[0] = body[0] with { Depth = deepLevels };
                    break;
                case 1:
                    var deep = new HeaderChild("Security", "urn:other", string.Empty, deepLevels);
                    header = header is null ? [deep] : [.. header, deep];
                    break;
                default:
                    extra ??= "after";
                    extraDepth = deepLevels;
                    break;
            }
        }

        return new SoapCase
        {
            Method = validHeaders || random.Next(20) != 0 ? "POST" : Pick(random, _otherMethods),
            ContentType = !validHeaders && random.Next(30) == 0 ? null : contentType,
            SoapAction = soapAction,
            ContentTypeAction = contentTypeAction,
            EnvelopeNamespace = envelopeNamespace,
            Declaration = random.Next(10) < 7,
            Doctype = doctype,
            Header = header,
            HeaderAfterBody = header is not null && random.Next(25) == 0,
            Body = body,
            BodyText = random.Next(20) == 0 ? Pick(random, _bodyTexts) : null,
            SecondBody = random.Next(30) == 0,
            Extra = extra,
            ExtraDepth = extraDepth,
        };
    }

    public static string RandomDoctype(Random random) => Pick(random, _doctypes);

    public static string Render(SoapCase soap, SoapStyle style)
    {
        var xml = new StringBuilder();
        if (soap.Declaration)
        {
            xml.Append("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
            Gap(xml, style);
        }

        if (soap.Doctype is not null)
        {
            xml.Append(soap.Doctype);
            Gap(xml, style);
        }

        var envelope = Name(style.EnvelopePrefix, "Envelope");
        xml.Append('<').Append(envelope).Append(' ').Append(Xmlns(style.EnvelopePrefix)).Append("=\"")
            .Append(soap.EnvelopeNamespace).Append("\">");
        Gap(xml, style);
        if (soap.Extra == "before")
        {
            Extra(xml, soap.ExtraDepth);
            Gap(xml, style);
        }

        if (soap.Header is { } header && !soap.HeaderAfterBody)
        {
            Header(xml, style, header);
        }

        Body(xml, style, soap);
        if (soap.SecondBody)
        {
            Body(xml, style, soap with { BodyText = null, Body = [new BodyChild("DeletePermit", "urn:permits", 0)] });
        }

        if (soap.Header is { } late && soap.HeaderAfterBody)
        {
            Header(xml, style, late);
        }

        if (soap.Extra == "after")
        {
            Extra(xml, soap.ExtraDepth);
            Gap(xml, style);
        }

        xml.Append("</").Append(envelope).Append('>');
        Gap(xml, style);
        return xml.ToString();
    }

    /// <summary>The rendered body with one to four random changes.</summary>
    public static byte[] Mutate(Random random, byte[] bytes)
    {
        var data = new List<byte>(bytes);
        var changes = random.Next(1, 5);
        for (var i = 0; i < changes; i++)
        {
            var at = data.Count == 0 ? 0 : random.Next(data.Count);
            switch (random.Next(5))
            {
                case 0 when data.Count > 0:
                    data[at] = (byte)random.Next(256);
                    break;
                case 1:
                    data.Insert(at, (byte)random.Next(256));
                    break;
                case 2 when data.Count > 0:
                    data.RemoveRange(at, Math.Min(random.Next(1, 16), data.Count - at));
                    break;
                case 3:
                    data.InsertRange(at, Encoding.UTF8.GetBytes(Pick(random, _mutationTokens)));
                    break;
                default:
                    var length = Math.Min(random.Next(1, 32), data.Count - at);
                    data.InsertRange(at, data.GetRange(at, length));
                    break;
            }
        }

        return [.. data];
    }

    /// <summary>A SOAP action as a caller might write it, naming one of the operations.</summary>
    private static string Action(Random random, bool quoted)
    {
        var operation = Pick(random, _operations);
        var action = random.Next(4) switch
        {
            0 => "urn:permits/" + operation,
            1 => "urn:permits#" + operation,
            2 => operation,
            _ => "http://example.test/service/" + operation,
        };

        return quoted ? "\"" + action + "\"" : action;
    }

    private static void Header(StringBuilder xml, SoapStyle style, HeaderChild[] children)
    {
        var header = Name(style.EnvelopePrefix, "Header");
        xml.Append('<').Append(header).Append('>');
        Gap(xml, style);
        foreach (var child in children)
        {
            var name = Name(style.ChildPrefix, child.LocalName);
            xml.Append('<').Append(name).Append(' ').Append(Xmlns(style.ChildPrefix)).Append("=\"")
                .Append(child.Namespace).Append("\">").Append(Nested(child.Depth)).Append(child.Text)
                .Append("</").Append(name).Append('>');
            Gap(xml, style);
        }

        xml.Append("</").Append(header).Append('>');
        Gap(xml, style);
    }

    private static void Body(StringBuilder xml, SoapStyle style, SoapCase soap)
    {
        var body = Name(style.EnvelopePrefix, "Body");
        xml.Append('<').Append(body).Append('>');
        Gap(xml, style);
        if (soap.BodyText is { } text)
        {
            xml.Append(text);
            Gap(xml, style);
        }

        foreach (var child in soap.Body)
        {
            var name = Name(style.ChildPrefix, child.LocalName);
            xml.Append('<').Append(name).Append(' ').Append(Xmlns(style.ChildPrefix)).Append("=\"")
                .Append(child.Namespace).Append("\">").Append(Nested(child.Depth))
                .Append("</").Append(name).Append('>');
            Gap(xml, style);
        }

        xml.Append("</").Append(body).Append('>');
        Gap(xml, style);
    }

    private static void Extra(StringBuilder xml, int depth) =>
        xml.Append("<x:Extra xmlns:x=\"urn:x\">").Append(Nested(depth)).Append("</x:Extra>");

    // Between elements, where whitespace and comments mean nothing to the reader.
    private static void Gap(StringBuilder xml, SoapStyle style)
    {
        if (style.Whitespace)
        {
            xml.Append("\n  ");
        }

        if (style.Comments)
        {
            xml.Append("<!-- GetPermit -->");
        }
    }

    private static string Name(string prefix, string localName) =>
        prefix.Length == 0 ? localName : prefix + ":" + localName;

    private static string Xmlns(string prefix) => prefix.Length == 0 ? "xmlns" : "xmlns:" + prefix;

    private static string Nested(int levels) =>
        string.Concat(Enumerable.Repeat("<d>", levels)) + string.Concat(Enumerable.Repeat("</d>", levels));

    private static string Pick(Random random, string[] values) => values[random.Next(values.Length)];
}
