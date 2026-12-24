using OpenTelemetry;
using OpenTelemetry.Logs;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// AUD-11 for operating logs over OTLP: an exception's message and stack trace can hold request data, so a record keeps
/// only the exception's type, as the <c>exception.type</c> attribute, as on the console. Runs before the export
/// processor.
/// </summary>
internal sealed class ExceptionTypeOnlyProcessor : BaseProcessor<LogRecord>
{
    public const string ExceptionTypeAttribute = "exception.type";

    public override void OnEnd(LogRecord data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Exception is not { } exception)
        {
            return;
        }

        data.Exception = null;
        var type = exception.GetType();
        var attributes = data.Attributes is { } kept
            ? new List<KeyValuePair<string, object?>>(kept)
            : new List<KeyValuePair<string, object?>>(1);
        attributes.Add(new KeyValuePair<string, object?>(ExceptionTypeAttribute, type.FullName ?? type.Name));
        data.Attributes = attributes;
    }
}
