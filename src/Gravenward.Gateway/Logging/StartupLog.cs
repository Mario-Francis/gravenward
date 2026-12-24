namespace Gravenward.Gateway.Logging;

/// <summary>
/// TEL-3: the records of the startup before the host's logging exists, such as why the policy file stops startup or
/// the IDN-12 warning. Each is written to stderr at once, synchronously, as one JSON line (<see cref="JsonLogLine"/>).
/// Once the host is built, <see cref="Replay"/> sends the same records over OTLP when export is on; only there, as the
/// console has them already.
/// </summary>
internal sealed class StartupLog
{
    public const string Category = "Gravenward.Gateway.Startup";

    private readonly TextWriter _output;
    private readonly List<Record> _records = [];

    public StartupLog(TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(output);
        _output = output;
    }

    /// <summary>Writes the record now. The exception gives its type only (AUD-11).</summary>
    public void Write(LogLevel level, string eventName, string message, Exception? exception = null)
    {
        JsonLogLine.Write(_output, level, Category, eventName, message, exception);
        _records.Add(new Record(level, eventName, message, exception));
    }

    /// <summary>
    /// Hands the records written so far to <paramref name="provider"/>, the host's OTLP logs; nothing when it is null
    /// (export off). Never throws.
    /// </summary>
    public void Replay(ILoggerProvider? provider)
    {
        if (provider is null)
        {
            return;
        }

        try
        {
            var logger = provider.CreateLogger(Category);
            foreach (var record in _records)
            {
                logger.Log(
                    record.Level,
                    new EventId(0, record.EventName),
                    record.Message,
                    record.Exception,
                    static (message, _) => message);
            }
        }
        catch (Exception)
        {
            // The console has the records; an export that fails takes nothing from the startup.
        }
    }

    private sealed record Record(LogLevel Level, string EventName, string Message, Exception? Exception);
}
