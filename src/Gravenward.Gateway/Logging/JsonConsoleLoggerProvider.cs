using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gravenward.Gateway.Logging;

/// <summary>
/// TEL-3: the console log, every record one JSON line on stderr (<see cref="JsonConsoleFormatter"/>). A record is
/// formatted on the thread that logs it and queued; a thread of its own writes the lines in order. With
/// <see cref="MaxQueueLength"/> lines waiting, as when nothing reads stderr, a record is dropped rather than block the
/// code that logs, and the next line written is a warning, in JSON like every other, that says how many were dropped.
/// </summary>
/// <remarks>
/// The framework's console logger is not used: in its drop mode it writes the count of dropped records as a line of
/// plain text of its own, which no option turns into JSON.
/// </remarks>
internal sealed class JsonConsoleLoggerProvider : ILoggerProvider
{
    /// <summary>The framework console logger's own default.</summary>
    public const int MaxQueueLength = 2500;

    public const string CategoryName = "Gravenward.Gateway.Logging";
    public const string DroppedEventName = "log_records_dropped";

    // As the framework's console logger: the most the host's disposal waits for the lines still queued.
    private static readonly TimeSpan _drainTimeout = TimeSpan.FromMilliseconds(1500);

    private readonly TextWriter _output;
    private readonly TimeProvider _time;
    private readonly JsonConsoleFormatter _formatter;
    private readonly BlockingCollection<string> _queue;
    private readonly Thread _writer;
    private long _dropped;
    private int _disposed;

    public JsonConsoleLoggerProvider()
        : this(Console.Error, TimeProvider.System, MaxQueueLength)
    {
    }

    /// <param name="output">Where the lines go; a test can pass its own.</param>
    /// <param name="maxQueueLength"><see cref="MaxQueueLength"/>; a test can make it smaller.</param>
    internal JsonConsoleLoggerProvider(TextWriter output, TimeProvider time, int maxQueueLength)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxQueueLength);
        _output = output;
        _time = time;
        _formatter = new JsonConsoleFormatter(time);
        _queue = new BlockingCollection<string>(new ConcurrentQueue<string>(), maxQueueLength);
        _writer = new Thread(WriteQueued) { IsBackground = true, Name = "Gravenward console log" };
        _writer.Start();
    }

    public ILogger CreateLogger(string categoryName) => new ConsoleLogger(this, categoryName);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _queue.CompleteAdding();

        // A writer stuck on a console that does not take its lines is left to the process's end.
        if (_writer.Join(_drainTimeout))
        {
            _queue.Dispose();
        }
    }

    /// <summary>Queues the line, or counts it as dropped when the queue is full.</summary>
    internal void Enqueue(string line)
    {
        bool queued;
        try
        {
            queued = _queue.TryAdd(line);
        }
        catch (InvalidOperationException)
        {
            // The provider is being disposed, or has been (ObjectDisposedException): written at once, as the
            // framework's console logger does.
            WriteLine(line);
            return;
        }

        if (!queued)
        {
            Interlocked.Increment(ref _dropped);
        }
    }

    private void WriteQueued()
    {
        try
        {
            foreach (var line in _queue.GetConsumingEnumerable())
            {
                WriteDropped();
                WriteLine(line);
            }

            WriteDropped();
        }
        catch (Exception)
        {
            // Nothing is left to report it to.
        }
    }

    private void WriteDropped()
    {
        var dropped = Interlocked.Exchange(ref _dropped, 0);
        if (dropped > 0)
        {
            WriteLine(JsonLogLine.Format(
                _time.GetUtcNow(),
                LogLevel.Warning,
                CategoryName,
                DroppedEventName,
                $"log records dropped because the console did not keep up: {dropped} (TEL-3)",
                exception: null));
        }
    }

    private void WriteLine(string line)
    {
        try
        {
            _output.Write(line);
            _output.Flush();
        }
        catch (Exception)
        {
            // A console that cannot be written to never fails the code that logs.
        }
    }

    private string Format<TState>(
        string category,
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        using var text = new StringWriter(CultureInfo.InvariantCulture);
        _formatter.Write(
            new LogEntry<TState>(logLevel, category, eventId, state, exception, formatter), null, text);
        return text.ToString();
    }

    private sealed class ConsoleLogger(JsonConsoleLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            ArgumentNullException.ThrowIfNull(formatter);
            provider.Enqueue(provider.Format(category, logLevel, eventId, state, exception, formatter));
        }
    }
}
