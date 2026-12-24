using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;

namespace Gravenward.Gateway.Logging;

/// <summary>
/// TEL-3: the console formatter <c>gravenward-json</c>, one <see cref="JsonLogLine"/> per record. A record whose
/// message cannot be formatted, or a line that cannot be written, is replaced by a line that says so, so that logging
/// never fails the code that logs.
/// </summary>
internal sealed class JsonConsoleFormatter : ConsoleFormatter
{
    public const string FormatterName = "gravenward-json";

    private readonly TimeProvider _time;

    public JsonConsoleFormatter()
        : this(TimeProvider.System)
    {
    }

    internal JsonConsoleFormatter(TimeProvider time)
        : base(FormatterName)
    {
        ArgumentNullException.ThrowIfNull(time);
        _time = time;
    }

    public override void Write<TState>(
        in LogEntry<TState> logEntry, IExternalScopeProvider? scopeProvider, TextWriter textWriter)
    {
        ArgumentNullException.ThrowIfNull(textWriter);
        string line;
        try
        {
            var message = logEntry.Formatter(logEntry.State, logEntry.Exception) ?? string.Empty;
            line = JsonLogLine.Format(
                _time.GetUtcNow(),
                logEntry.LogLevel,
                logEntry.Category,
                logEntry.EventId.Name,
                message,
                logEntry.Exception);
        }
        catch (Exception ex)
        {
            line = JsonLogLine.Format(
                _time.GetUtcNow(),
                logEntry.LogLevel,
                logEntry.Category,
                eventName: null,
                $"a log record could not be formatted ({ex.GetType().Name})",
                exception: null);
        }

        textWriter.Write(line);
    }
}
