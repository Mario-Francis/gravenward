using System.Xml;
using System.Xml.Linq;

namespace LegacyPermits;

// Plays an old SOAP system with no access control: it runs whatever operation the SOAP Body names.
internal sealed class PermitService(PermitStore store, ILogger<PermitService> logger)
{
    public const string Path = "/PermitService.asmx";

    // Request body cap in bytes. Kestrel enforces it too (see Program.cs).
    // Above the gateway's default 10 MB route limit (RTE-9), so the gateway's limit is the one tested.
    public const int MaxBodyBytes = 16 * 1024 * 1024;

    public async Task<IResult> HandleAsync(HttpContext context)
    {
        if (SoapVersions.FromContentType(context.Request.ContentType) is not { } version)
        {
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }

        // SOAPAction (SOAP 1.1) and the Content-Type action parameter (SOAP 1.2) are ignored on purpose.
        // Checking them against the Body's operation is the gateway's job (POL-6), not this service's.

        var cancellationToken = context.RequestAborted;
        var body = await ReadBodyAsync(context.Request, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        try
        {
            var document = await LoadAsync(body, cancellationToken).ConfigureAwait(false);
            if (document is null)
            {
                return SoapWriter.ClientFault(version, "The request body is not well-formed XML, or it contains a DTD.");
            }

            return Dispatch(version, document);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            PermitServiceLog.UnexpectedError(logger, exception);
            return SoapWriter.ServerFault(version, "The service could not process the request.");
        }
    }

    private IResult Dispatch(SoapVersion version, XDocument document)
    {
        var envelopeNamespace = version.EnvelopeNamespace();
        var root = document.Root;

        if (root is null || root.Name.LocalName != "Envelope")
        {
            return SoapWriter.ClientFault(version, "The request is not a SOAP envelope.");
        }

        if (root.Name.Namespace != envelopeNamespace)
        {
            return SoapWriter.ClientFault(version, "The envelope namespace does not match the SOAP version of the Content-Type.");
        }

        var operation = root.Element(envelopeNamespace + "Body")?.Elements().FirstOrDefault();
        if (operation is null)
        {
            return SoapWriter.ClientFault(version, "The SOAP Body has no operation element.");
        }

        // Operations are matched on the local name of the first child of Body, like the gateway does.
        var outcome = operation.Name.LocalName switch
        {
            "SubmitPermit" => SubmitPermit(operation),
            "GetPermitStatus" => GetPermitStatus(operation),
            "GetPermit" => GetPermit(operation),
            "ListPermits" => ListPermits(),
            "DeletePermit" => DeletePermit(operation),
            _ => OperationOutcome.ClientFault("Unknown operation."),
        };

        if (outcome.Response is { } response)
        {
            return SoapWriter.Success(version, response);
        }

        var reason = outcome.FaultReason ?? "The request could not be processed.";
        return outcome.IsServerFault ? SoapWriter.ServerFault(version, reason) : SoapWriter.ClientFault(version, reason);
    }

    private OperationOutcome SubmitPermit(XElement operation)
    {
        var applicantName = Parameter(operation, "ApplicantName");
        var address = Parameter(operation, "Address");
        var permitType = Parameter(operation, "PermitType");
        if (applicantName is null || address is null || permitType is null)
        {
            return OperationOutcome.ClientFault("ApplicantName, Address and PermitType are required.");
        }

        var permit = store.TryAdd(applicantName, address, permitType);
        if (permit is null)
        {
            return OperationOutcome.ServerFault("The permit store is full.");
        }

        return OperationOutcome.Success(
            ServiceElement("SubmitPermitResponse", ServiceElement("PermitId", permit.PermitId), ServiceElement("Status", permit.Status)));
    }

    private OperationOutcome GetPermitStatus(XElement operation)
    {
        var permitId = Parameter(operation, "PermitId");
        if (permitId is null)
        {
            return OperationOutcome.ClientFault("PermitId is required.");
        }

        var permit = store.Find(permitId);
        if (permit is null)
        {
            return OperationOutcome.ClientFault("Permit not found.");
        }

        return OperationOutcome.Success(ServiceElement("GetPermitStatusResponse", ServiceElement("Status", permit.Status)));
    }

    private OperationOutcome GetPermit(XElement operation)
    {
        var permitId = Parameter(operation, "PermitId");
        if (permitId is null)
        {
            return OperationOutcome.ClientFault("PermitId is required.");
        }

        var permit = store.Find(permitId);
        if (permit is null)
        {
            return OperationOutcome.ClientFault("Permit not found.");
        }

        return OperationOutcome.Success(ServiceElement("GetPermitResponse", PermitFields(permit)));
    }

    private OperationOutcome ListPermits()
    {
        var permits = store.GetAll().Select(permit => ServiceElement("Permit", PermitFields(permit)));
        return OperationOutcome.Success(ServiceElement("ListPermitsResponse", permits));
    }

    private OperationOutcome DeletePermit(XElement operation)
    {
        var permitId = Parameter(operation, "PermitId");
        if (permitId is null)
        {
            return OperationOutcome.ClientFault("PermitId is required.");
        }

        // An unknown id is not a fault here: the reply just says nothing was deleted.
        var deleted = store.Remove(permitId);
        return OperationOutcome.Success(ServiceElement("DeletePermitResponse", ServiceElement("Deleted", deleted ? "true" : "false")));
    }

    // Parameters are matched on local name; the value is trimmed and must not be empty.
    private static string? Parameter(XElement operation, string name)
    {
        var element = operation.Elements().FirstOrDefault(child => child.Name.LocalName == name);
        var value = element?.Value.Trim();
        return string.IsNullOrEmpty(value) ? null : value;
    }

    private static XElement[] PermitFields(Permit permit) =>
    [
        ServiceElement("PermitId", permit.PermitId),
        ServiceElement("ApplicantName", permit.ApplicantName),
        ServiceElement("Address", permit.Address),
        ServiceElement("PermitType", permit.PermitType),
        ServiceElement("Status", permit.Status),
    ];

    private static XElement ServiceElement(string name, params object[] content) => new(SoapNames.Service + name, content);

    // Reads the whole body, up to MaxBodyBytes. Returns null when the body is too large.
    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        if (request.ContentLength > MaxBodyBytes)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        try
        {
            while (true)
            {
                var read = await request.Body.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                if (buffer.Length + read > MaxBodyBytes)
                {
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }
        }
        catch (BadHttpRequestException exception) when (exception.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return null;
        }

        return buffer.ToArray();
    }

    // Safe XML loading: no DTDs, no resolver, a size cap. Returns null for bad or empty XML.
    private static async Task<XDocument?> LoadAsync(byte[] body, CancellationToken cancellationToken)
    {
        var settings = new XmlReaderSettings
        {
            Async = true,
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxBodyBytes,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = true,
        };

        using var stream = new MemoryStream(body, writable: false);
        using var reader = XmlReader.Create(stream, settings);
        try
        {
            return await XDocument.LoadAsync(reader, LoadOptions.None, cancellationToken).ConfigureAwait(false);
        }
        catch (XmlException)
        {
            return null;
        }
    }
}

internal readonly record struct OperationOutcome(XElement? Response, string? FaultReason, bool IsServerFault)
{
    public static OperationOutcome Success(XElement response) => new(response, null, false);

    public static OperationOutcome ClientFault(string reason) => new(null, reason, false);

    public static OperationOutcome ServerFault(string reason) => new(null, reason, true);
}

internal static partial class PermitServiceLog
{
    // Logs the exception only. Request bodies, headers and tokens are never logged.
    [LoggerMessage(EventId = 1, Level = LogLevel.Error, Message = "Unexpected error while handling a SOAP request")]
    public static partial void UnexpectedError(ILogger logger, Exception exception);
}
