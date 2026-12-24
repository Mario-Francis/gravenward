using System.Globalization;
using System.Text.Json;
using Gravenward.Gateway.Logging;
using Gravenward.Gateway.Telemetry;
using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.Tests.Logging;

// T16, TEL-3: the console log writes each record as one JSON line, in order, off the thread that logs; when the console
// does not keep up it drops records rather than block, and says how many in a JSON line of its own, never in plain
// text. Also the startup's own lines (StartupLog), and the SDK diagnostics settings that are removed.
public sealed class JsonConsoleLoggerProviderTests : IDisposable
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    private readonly ManualResetEventSlim _entered = new();
    private readonly ManualResetEventSlim _release = new();

    public void Dispose()
    {
        _release.Set();
        _entered.Dispose();
        _release.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void RecordsAreJsonLinesInOrder()
    {
        _release.Set();
        using var output = new HeldWriter(_entered, _release);
        using (var provider = new JsonConsoleLoggerProvider(output, TimeProvider.System, maxQueueLength: 10))
        {
            var logger = provider.CreateLogger("Gravenward.Gateway.Tests");
            logger.Log(LogLevel.Information, new EventId(1, "first"), "one", null, static (state, _) => state);
            logger.Log(LogLevel.Error, new EventId(2, "second"), "two \"quoted\"\nline", null, (state, _) => state);
        }

        var lines = Lines(output);
        Assert.Equal("first,second", Events(lines));
        Assert.Equal("two \"quoted\"\nline", lines[1].GetProperty("message").GetString());
    }

    // The writer holds the first line while four more are logged into a queue of two: two are dropped, and the next
    // line written says so, as JSON.
    [Fact]
    public void FullQueueDropsAndSaysHowManyInJson()
    {
        using var output = new HeldWriter(_entered, _release);
        using (var provider = new JsonConsoleLoggerProvider(output, TimeProvider.System, maxQueueLength: 2))
        {
            var logger = provider.CreateLogger("Gravenward.Gateway.Tests");
            Log(logger, "held");
            Assert.True(_entered.Wait(_timeout, TestContext.Current.CancellationToken), "nothing was written");
            Log(logger, "queued-1");
            Log(logger, "queued-2");
            Log(logger, "dropped-1");
            Log(logger, "dropped-2");
            _release.Set();
        }

        var lines = Lines(output);
        Assert.Equal($"held,{JsonConsoleLoggerProvider.DroppedEventName},queued-1,queued-2", Events(lines));
        Assert.Equal("warning", lines[1].GetProperty("level").GetString());
        Assert.Equal(
            "log records dropped because the console did not keep up: 2 (TEL-3)",
            lines[1].GetProperty("message").GetString());
    }

    [Fact]
    public void RecordAfterTheDisposeIsWrittenAtOnce()
    {
        _release.Set();
        using var output = new HeldWriter(_entered, _release);
        var provider = new JsonConsoleLoggerProvider(output, TimeProvider.System, maxQueueLength: 10);
        var logger = provider.CreateLogger("Gravenward.Gateway.Tests");
        provider.Dispose();

        Log(logger, "late");

        Assert.Equal("late", Assert.Single(Lines(output)).GetProperty("event").GetString());
    }

    [Fact]
    public void StartupLogWritesJsonAtOnceAndReplaysOverTheProviderOnly()
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        var startup = new StartupLog(output);
        startup.Write(LogLevel.Warning, "http_issuers_allowed", "a warning");
        startup.Write(LogLevel.Critical, "startup_failed", "failed", new IOException("secret value"));
        var line = output.ToString();
        var replayed = new List<(LogLevel Level, string? Event, string Message, Exception? Exception)>();

        startup.Replay(new Capturing(replayed));
        startup.Replay(provider: null);

        Assert.Equal(line, output.ToString());
        Assert.DoesNotContain("secret value", line, StringComparison.Ordinal);
        Assert.Contains("\"exception\":\"System.IO.IOException\"", line, StringComparison.Ordinal);
        Assert.Equal(
            "Warning http_issuers_allowed a warning|Critical startup_failed failed",
            string.Join('|', replayed.Select(record => $"{record.Level} {record.Event} {record.Message}")));
        Assert.IsType<IOException>(replayed[1].Exception);
    }

    // TEL-3: every spelling the SDK's configuration reads as one of its diagnostics settings.
    [Theory]
    [InlineData("OTEL_DOTNET_SELF_DIAGNOSTICS_SINKS", true)]
    [InlineData("otel_dotnet_self_diagnostics_sinks", true)]
    [InlineData("OTEL_DOTNET_SELF_DIAGNOSTICS_LOG_DIRECTORY", true)]
    [InlineData("OTEL_DOTNET_SELF_DIAGNOSTICS_ENV_VARS", true)]
    [InlineData("OTEL_LOG_LEVEL", true)]
    [InlineData("OpenTelemetry__SelfDiagnostics__LogToStderr", true)]
    [InlineData("OPENTELEMETRY:SELFDIAGNOSTICS:LOGDIRECTORY", true)]
    [InlineData("OTEL_EXPORTER_OTLP_ENDPOINT", false)]
    [InlineData("OTEL_LOG_LEVELS", false)]
    [InlineData("OpenTelemetry__SelfDiagnosticsX", false)]
    public void SdkDiagnosticsSettingsAreKnownInAnyCase(string name, bool expected)
    {
        Assert.Equal(expected, SdkDiagnostics.IsDiagnosticsSetting(name));
    }

    private static void Log(ILogger logger, string eventName) =>
        logger.Log(LogLevel.Information, new EventId(0, eventName), eventName, null, static (state, _) => state);

    private static string Events(List<JsonElement> lines) =>
        string.Join(',', lines.Select(line => line.GetProperty("event").GetString()));

    private static List<JsonElement> Lines(HeldWriter output)
    {
        var lines = new List<JsonElement>();
        foreach (var line in output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            using var document = JsonDocument.Parse(line);
            lines.Add(document.RootElement.Clone());
        }

        return lines;
    }

    // Holds its first write until released, as a console nobody reads does.
    private sealed class HeldWriter(ManualResetEventSlim entered, ManualResetEventSlim release)
        : StringWriter(CultureInfo.InvariantCulture)
    {
        private readonly Lock _gate = new();

        public override void Write(string? value)
        {
            entered.Set();
            release.Wait(_timeout, TestContext.Current.CancellationToken);
            lock (_gate)
            {
                base.Write(value);
            }
        }

        public override string ToString()
        {
            lock (_gate)
            {
                return base.ToString();
            }
        }
    }

    private sealed class Capturing(List<(LogLevel, string?, string, Exception?)> records) : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            records.Add((logLevel, eventId.Name, formatter(state, exception), exception));

        public void Dispose()
        {
        }
    }
}
