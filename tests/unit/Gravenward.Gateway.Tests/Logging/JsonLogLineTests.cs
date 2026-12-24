using System.Globalization;
using System.Text.Json;
using Gravenward.Gateway.Logging;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gravenward.Gateway.Tests.Logging;

// T16, TEL-3: one JSON object per line with ts, level, category, event, message and the exception's type only; no
// scopes or state values; quotes, backslashes and line breaks escaped so a record is always one line.
public sealed class JsonLogLineTests
{
    private static readonly DateTimeOffset _time = new(2026, 12, 24, 9, 30, 15, 123, TimeSpan.FromHours(2));

    [Fact]
    public void RecordIsOneLineInTheAgreedShape()
    {
        var line = JsonLogLine.Format(
            _time,
            LogLevel.Warning,
            "Gravenward.Gateway.Anchoring.AnchorService",
            "anchoring_off",
            "anchoring is off",
            exception: null);

        Assert.Equal(
            """{"ts":"2026-12-24T07:30:15.123Z","level":"warning","category":"Gravenward.Gateway.Anchoring."""
                + """AnchorService","event":"anchoring_off","message":"anchoring is off"}""" + "\n",
            line);
    }

    [Fact]
    public void RecordWithoutAnEventNameHasNoEvent()
    {
        var line = JsonLogLine.Format(_time, LogLevel.Information, "Microsoft.Hosting.Lifetime", null, "started", null);

        Assert.DoesNotContain("\"event\"", line, StringComparison.Ordinal);
    }

    // The message and stack of an exception can hold request data (AUD-11); only its type is written.
    [Fact]
    public void ExceptionIsItsTypeOnly()
    {
        var line = JsonLogLine.Format(
            _time, LogLevel.Error, "c", "e", "failed", new IOException("Bearer eyJhbGciOiJSUzI1NiJ9.secret"));

        var record = Parse(line);
        Assert.Equal("System.IO.IOException", record.GetProperty("exception").GetString());
        Assert.DoesNotContain("secret", line, StringComparison.Ordinal);
    }

    [Fact]
    public void QuotesBackslashesAndLineBreaksAreEscaped()
    {
        const string message = "a \"quoted\" C:\\path\nsecond line\r\tand a tab";

        var line = JsonLogLine.Format(_time, LogLevel.Information, "c", null, message, null);

        Assert.Single(line.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        Assert.EndsWith("\n", line, StringComparison.Ordinal);
        Assert.Contains("""a \"quoted\" C:\\path\nsecond line\r\tand a tab""", line, StringComparison.Ordinal);
        Assert.Equal(message, Parse(line).GetProperty("message").GetString());
    }

    // Kept readable for log searches: only what JSON needs is escaped.
    [Fact]
    public void ApostrophesSlashesAndOtherTextAreWrittenAsTheyAre()
    {
        const string message = "issuer 'keycloak' authority must use https:// <é> & +";

        var line = JsonLogLine.Format(_time, LogLevel.Critical, "c", null, message, null);

        Assert.Contains(message, line, StringComparison.Ordinal);
    }

    [Fact]
    public void LoneSurrogateBecomesTheReplacementCharacter()
    {
        var line = JsonLogLine.Format(_time, LogLevel.Information, "c", null, "a\uD800b\uDC00c\uD83D\uDE00", null);

        Assert.Equal("a\uFFFDb\uFFFDc\uD83D\uDE00", Parse(line).GetProperty("message").GetString());
    }

    [Theory]
    [InlineData(LogLevel.Trace, "trace")]
    [InlineData(LogLevel.Debug, "debug")]
    [InlineData(LogLevel.Information, "information")]
    [InlineData(LogLevel.Warning, "warning")]
    [InlineData(LogLevel.Error, "error")]
    [InlineData(LogLevel.Critical, "critical")]
    public void LevelsAreLowercase(LogLevel level, string name)
    {
        var line = JsonLogLine.Format(_time, level, "c", null, "m", null);

        Assert.Equal(name, Parse(line).GetProperty("level").GetString());
    }

    // The formatter writes no scope and no state value, only the formatted message.
    [Fact]
    public void FormatterWritesTheMessageAndNoStateOrScope()
    {
        var formatter = new JsonConsoleFormatter(new FixedTime(_time));
        var scopes = new LoggerExternalScopeProvider();
        using var scope = scopes.Push("scope-value-1234");
        KeyValuePair<string, object?>[] state = [new("Path", "/state-value-5678"), new("{OriginalFormat}", "x")];
        var entry = new LogEntry<KeyValuePair<string, object?>[]>(
            LogLevel.Warning,
            "Gravenward.Test",
            new EventId(7, "test_event"),
            state,
            exception: null,
            static (_, _) => "formatted");
        using var output = new StringWriter(CultureInfo.InvariantCulture);

        formatter.Write(entry, scopes, output);

        Assert.Equal(
            """{"ts":"2026-12-24T07:30:15.123Z","level":"warning","category":"Gravenward.Test","event":"test_"""
                + """event","message":"formatted"}""" + "\n",
            output.ToString());
        Assert.Equal(JsonConsoleFormatter.FormatterName, formatter.Name);
        Assert.Equal("gravenward-json", formatter.Name);
    }

    // A message that throws while it is formatted still gives a line, and the code that logs goes on.
    [Fact]
    public void MessageThatCannotBeFormattedStillGivesALine()
    {
        var formatter = new JsonConsoleFormatter(new FixedTime(_time));
        var entry = new LogEntry<string>(
            LogLevel.Error, "c", default, "state", null, static (_, _) => throw new FormatException("broken"));
        using var output = new StringWriter(CultureInfo.InvariantCulture);

        formatter.Write(entry, null, output);

        var record = Parse(output.ToString());
        Assert.Equal(
            "a log record could not be formatted (FormatException)", record.GetProperty("message").GetString());
    }

    [Fact]
    public void StartupLineIsWrittenAtOnce()
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);

        JsonLogLine.Write(output, LogLevel.Critical, "Gravenward.Gateway.Startup", "policy_error", "policy error: x");

        var record = Parse(output.ToString());
        Assert.Equal("critical", record.GetProperty("level").GetString());
        Assert.Equal("Gravenward.Gateway.Startup", record.GetProperty("category").GetString());
        Assert.Equal("policy_error", record.GetProperty("event").GetString());
        Assert.Equal("policy error: x", record.GetProperty("message").GetString());
        Assert.EndsWith("Z", record.GetProperty("ts").GetString(), StringComparison.Ordinal);
    }

    private static JsonElement Parse(string line)
    {
        using var document = JsonDocument.Parse(line);
        return document.RootElement.Clone();
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
