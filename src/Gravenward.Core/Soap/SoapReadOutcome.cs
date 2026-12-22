namespace Gravenward.Core.Soap;

public enum SoapReadOutcome
{
    Ok,
    InvalidSoapRequest,
    InvalidXml,
    OperationUnknown,
    ActionMismatch,
    BodyTooLarge,
}
