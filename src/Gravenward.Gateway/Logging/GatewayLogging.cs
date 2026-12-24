using Gravenward.Gateway.Telemetry;
using Microsoft.Extensions.Logging.Console;

namespace Gravenward.Gateway.Logging;

/// <summary>
/// TEL-3: the operating log. Every record goes to the console as one JSON line (<see cref="JsonConsoleFormatter"/>),
/// all of them on stderr, and, when export is on, the same records over OTLP (<see cref="TelemetryExport"/>). The
/// console's queue drops records rather than blocking the code that logs when it is full. Information and above, with
/// the framework's request and forwarding lines held back to warnings, as they carry query strings and upstream URLs
/// (AUD-11); per-request lines are never written.
/// </summary>
internal static class GatewayLogging
{
    public static void Configure(ILoggingBuilder logging, TelemetryExport telemetry)
    {
        ArgumentNullException.ThrowIfNull(logging);
        ArgumentNullException.ThrowIfNull(telemetry);

        logging.ClearProviders();
        logging.SetMinimumLevel(LogLevel.Information);
        logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        logging.AddFilter("Yarp", LogLevel.Warning);
        logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning);
        logging.AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Information);
        logging.AddConsole(options =>
        {
            options.FormatterName = JsonConsoleFormatter.FormatterName;
            options.LogToStandardErrorThreshold = LogLevel.Trace;
            options.QueueFullMode = ConsoleLoggerQueueFullMode.DropWrite;
        });
        logging.AddConsoleFormatter<JsonConsoleFormatter, ConsoleFormatterOptions>();
        if (telemetry.LoggerProvider is { } otlp)
        {
            logging.AddProvider(otlp);
        }
    }
}
