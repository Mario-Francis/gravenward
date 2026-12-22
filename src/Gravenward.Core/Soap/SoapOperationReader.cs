using System.Text;
using System.Xml;

namespace Gravenward.Core.Soap;

// POL-6: finds the SOAP operation, the local name of the single child element of the Body, with a forward-only
// reader. The method, Content-Type and SOAPAction are checked first, without reading the body. After that the whole
// body is read before deciding, so that when a request has several problems the outcome is the first of: BodyTooLarge,
// InvalidXml, InvalidSoapRequest, OperationUnknown, ActionMismatch. Errors other than malformed XML are not caught; the
// decision engine turns them into a deny (NFR-2).
public static class SoapOperationReader
{
    private const string _post = "POST";
    private const string _soap11Namespace = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _soap12Namespace = "http://www.w3.org/2003/05/soap-envelope";
    private const string _envelope = "Envelope";
    private const string _header = "Header";
    private const string _body = "Body";
    private const string _wsaAction = "Action";
    private const string _wsaNamespace = "http://www.w3.org/2005/08/addressing";
    private const string _wsaNamespace2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

    // XmlReader.Depth is 0 for the Envelope, so an element at depth 64 is the 65th level.
    private const int _maxElementDepth = 64;

    public static async Task<SoapReadResult> ReadAsync(
        string method,
        string? contentType,
        string? soapActionHeader,
        Stream body,
        long maxBodyBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(body);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBodyBytes);
        cancellationToken.ThrowIfCancellationRequested();

        if (!string.Equals(method, _post, StringComparison.Ordinal))
        {
            return SoapReadResult.Failure(SoapReadOutcome.InvalidSoapRequest, version: null);
        }

        if (!SoapContentType.TryParse(contentType, out var parsedContentType))
        {
            return SoapReadResult.Failure(SoapReadOutcome.InvalidSoapRequest, version: null);
        }

        var version = parsedContentType.Version;
        if (HoldsSeveralActions(soapActionHeader))
        {
            return SoapReadResult.Failure(SoapReadOutcome.InvalidSoapRequest, version);
        }

        await using var limited = new LimitedReadStream(body, maxBodyBytes, cancellationToken);
        var (outcome, operation, wsaAction) = await ReadEnvelopeAsync(limited, version);

        // The XML reader may stop early on an error; the rest still counts toward the limit.
        await limited.DrainAsync(cancellationToken);
        if (limited.LimitExceeded)
        {
            return SoapReadResult.Failure(SoapReadOutcome.BodyTooLarge, version);
        }

        if (outcome != SoapReadOutcome.Ok || operation is null)
        {
            return SoapReadResult.Failure(outcome, version);
        }

        if (!ActionMatches(soapActionHeader, operation)
            || !ActionMatches(parsedContentType.Action, operation)
            || !ActionMatches(wsaAction, operation))
        {
            return SoapReadResult.Failure(SoapReadOutcome.ActionMismatch, version);
        }

        return SoapReadResult.Success(version, operation);
    }

    private static async Task<(SoapReadOutcome Outcome, string? Operation, string? WsaAction)> ReadEnvelopeAsync(
        LimitedReadStream body,
        SoapVersion version)
    {
        var envelopeNamespace = version == SoapVersion.Soap11 ? _soap11Namespace : _soap12Namespace;
        var invalid = false;
        var sawHeader = false;
        var sawBody = false;
        var inBody = false;
        var inHeader = false;
        var bodyElements = 0;
        string? operation = null;
        var wsaActions = 0;
        var inWsaAction = false;
        var wsaAction = new StringBuilder();

        try
        {
            using var reader = XmlReader.Create(body, CreateSettings());
            while (await reader.ReadAsync())
            {
                var depth = reader.Depth;
                switch (reader.NodeType)
                {
                    case XmlNodeType.Element when depth >= _maxElementDepth:
                        return (SoapReadOutcome.InvalidXml, null, null);

                    case XmlNodeType.Element when depth == 0:
                        // Also catches an Envelope of the other SOAP version than the Content-Type says.
                        invalid |= !IsSoapElement(reader, _envelope, envelopeNamespace);
                        break;

                    case XmlNodeType.Element when depth == 1:
                        inBody = false;
                        inHeader = false;
                        if (!sawHeader && !sawBody && IsSoapElement(reader, _header, envelopeNamespace))
                        {
                            sawHeader = true;
                            inHeader = !reader.IsEmptyElement;
                        }
                        else if (!sawBody && IsSoapElement(reader, _body, envelopeNamespace))
                        {
                            sawBody = true;
                            inBody = !reader.IsEmptyElement;
                        }
                        else
                        {
                            // Anything else, a second Body included: an upstream might read it differently.
                            invalid = true;
                        }

                        break;

                    case XmlNodeType.Element when depth == 2 && inBody:
                        bodyElements++;
                        operation ??= reader.LocalName;
                        break;

                    case XmlNodeType.Element when depth == 2 && inHeader && IsWsaAction(reader):
                        wsaActions++;
                        inWsaAction = !reader.IsEmptyElement;
                        break;

                    case XmlNodeType.Element when depth == 3 && inWsaAction:
                        invalid = true;
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace
                        when depth == 3 && inWsaAction:
                        wsaAction.Append(await reader.GetValueAsync());
                        break;

                    case XmlNodeType.EndElement when depth == 2:
                        inWsaAction = false;
                        break;

                    case XmlNodeType.EndElement when depth == 1:
                        inBody = false;
                        inHeader = false;
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA when depth == 1 || (depth == 2 && inBody):
                        invalid |= !IsXmlWhitespace(await reader.GetValueAsync());
                        break;

                    case XmlNodeType.ProcessingInstruction when depth > 0:
                        invalid = true;
                        break;

                    default:
                        break;
                }
            }
        }
        catch (XmlException)
        {
            return (SoapReadOutcome.InvalidXml, null, null);
        }

        if (invalid || !sawBody || wsaActions > 1)
        {
            return (SoapReadOutcome.InvalidSoapRequest, null, null);
        }

        if (bodyElements != 1)
        {
            return (SoapReadOutcome.OperationUnknown, null, null);
        }

        return (SoapReadOutcome.Ok, operation, wsaActions == 1 ? wsaAction.ToString() : null);
    }

    private static XmlReaderSettings CreateSettings() => new()
    {
        Async = true,
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        IgnoreComments = true,
        IgnoreWhitespace = false,
        IgnoreProcessingInstructions = false,
        CloseInput = false,
    };

    private static bool IsSoapElement(XmlReader reader, string localName, string envelopeNamespace) =>
        reader.LocalName == localName && reader.NamespaceURI == envelopeNamespace;

    private static bool IsWsaAction(XmlReader reader) =>
        reader.LocalName == _wsaAction && reader.NamespaceURI is _wsaNamespace or _wsaNamespace2004;

    private static bool IsXmlWhitespace(string value)
    {
        foreach (var c in value)
        {
            if (!XmlConvert.IsWhitespaceChar(c))
            {
                return false;
            }
        }

        return true;
    }

    // A SOAPAction value is one action when, trimmed, it is one quoted string with no quote inside (commas inside are
    // part of the URI: "urn:a,b/Get" is one action), or it is unquoted with no comma. Anything else, such as "a", "b" or
    // a,b, could be read as a list by the older system. An escaped quote inside is refused too, as not every reader
    // honours the escape.
    private static bool HoldsSeveralActions(string? soapAction)
    {
        if (soapAction is null)
        {
            return false;
        }

        var value = soapAction.AsSpan().Trim();
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            return value[1..^1].Contains('"');
        }

        return value.Contains(',');
    }

    // Case-sensitive, like soap_operation in rules (6.2).
    private static bool ActionMatches(string? action, string operation)
    {
        if (action is null)
        {
            return true;
        }

        var value = action.AsSpan().Trim();
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            value = value[1..^1].Trim();
        }

        if (value.IsEmpty)
        {
            return true;
        }

        var lastSeparator = Math.Max(value.LastIndexOf('/'), value.LastIndexOf('#'));
        return value[(lastSeparator + 1)..].Equals(operation.AsSpan(), StringComparison.Ordinal);
    }
}
