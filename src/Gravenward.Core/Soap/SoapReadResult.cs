namespace Gravenward.Core.Soap;

public sealed class SoapReadResult
{
    private SoapReadResult(SoapReadOutcome outcome, SoapVersion? version, string? operation)
    {
        Outcome = outcome;
        Version = version;
        Operation = operation;
        ErrorCode = outcome switch
        {
            SoapReadOutcome.Ok => null,
            SoapReadOutcome.InvalidSoapRequest => "invalid_soap_request",
            SoapReadOutcome.InvalidXml => "invalid_xml",
            SoapReadOutcome.OperationUnknown => "soap_operation_unknown",
            SoapReadOutcome.ActionMismatch => "soap_action_mismatch",
            SoapReadOutcome.BodyTooLarge => "body_too_large",
            _ => throw new ArgumentOutOfRangeException(nameof(outcome), outcome, null),
        };
        StatusCode = outcome switch
        {
            SoapReadOutcome.Ok => 200,
            SoapReadOutcome.InvalidSoapRequest or SoapReadOutcome.InvalidXml => 400,
            SoapReadOutcome.OperationUnknown or SoapReadOutcome.ActionMismatch => 403,
            _ => 413,
        };
    }

    public SoapReadOutcome Outcome { get; }

    // Set only when Outcome is Ok.
    public string? Operation { get; }

    // From the Content-Type; null when the request was rejected before the Content-Type was read.
    public SoapVersion? Version { get; }

    // The section 7.4 reason code; null when Outcome is Ok.
    public string? ErrorCode { get; }

    public int StatusCode { get; }

    internal static SoapReadResult Success(SoapVersion version, string operation) =>
        new(SoapReadOutcome.Ok, version, operation);

    internal static SoapReadResult Failure(SoapReadOutcome outcome, SoapVersion? version)
    {
        if (outcome == SoapReadOutcome.Ok)
        {
            throw new ArgumentOutOfRangeException(nameof(outcome), outcome, null);
        }

        return new SoapReadResult(outcome, version, operation: null);
    }
}
