using Microsoft.Extensions.Logging;

namespace Gravenward.Audit.Tests.Support;

/// <summary>
/// An operating log (TEL-3) that keeps each record's level, event name and message, safe to read while the writer
/// runs. Records of every level are kept.
/// </summary>
internal sealed class TestLog : ILogger, IDisposable
{
    private readonly List<TestLogRecord> _records = [];

    /// <summary>The messages, in order.</summary>
    public IReadOnlyList<string> Lines => [.. Records.Select(record => record.Message)];

    public IReadOnlyList<TestLogRecord> Records
    {
        get
        {
            lock (_records)
            {
                return [.. _records];
            }
        }
    }

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        ArgumentNullException.ThrowIfNull(formatter);
        var record = new TestLogRecord(logLevel, eventId.Name, formatter(state, exception), exception);
        lock (_records)
        {
            _records.Add(record);
        }
    }

    /// <summary>The messages, one per line.</summary>
    public override string ToString() => string.Join('\n', Lines);

    public void Dispose()
    {
    }
}

internal sealed record TestLogRecord(LogLevel Level, string? EventName, string Message, Exception? Exception);
