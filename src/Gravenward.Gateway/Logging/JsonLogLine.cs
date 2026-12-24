using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Gravenward.Gateway.Logging;

/// <summary>
/// TEL-3: one operating log record as one line of JSON, ended by LF: <c>ts</c> (UTC, RFC 3339 with milliseconds),
/// <c>level</c> (<c>trace</c>, <c>debug</c>, <c>information</c>, <c>warning</c>, <c>error</c> or <c>critical</c>),
/// <c>category</c>, <c>event</c> (the event's name, left out when it has none), <c>message</c>, and <c>exception</c>,
/// the exception's type only, left out when there is none. No scopes and no state values: what a record holds is its
/// message, which follows AUD-11. Text that is not valid UTF-16 has U+FFFD in its place.
/// </summary>
internal static class JsonLogLine
{
    // Only quotes, backslashes and control characters are escaped: the lines are read by people and log tools, never
    // put into HTML, so the default encoder's escaping of characters such as ' and + would only make them harder to
    // read and to search.
    private static readonly JsonWriterOptions _options = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Indented = false,
    };

    public static string Format(
        DateTimeOffset timestamp,
        LogLevel level,
        string category,
        string? eventName,
        string message,
        Exception? exception)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var json = new Utf8JsonWriter(buffer, _options))
        {
            json.WriteStartObject();
            json.WriteString("ts", timestamp.UtcDateTime.ToString(
                "yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture));
            json.WriteString("level", LevelName(level));
            json.WriteString("category", Valid(category));
            if (!string.IsNullOrEmpty(eventName))
            {
                json.WriteString("event", Valid(eventName));
            }

            json.WriteString("message", Valid(message));
            if (exception is not null)
            {
                var type = exception.GetType();
                json.WriteString("exception", type.FullName ?? type.Name);
            }

            json.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }

    /// <summary>
    /// Writes a record before the host's logging exists, such as why the policy file stops startup, synchronously, in
    /// the shape of every other line. Never throws.
    /// </summary>
    public static void Write(
        TextWriter output,
        LogLevel level,
        string category,
        string eventName,
        string message,
        Exception? exception = null)
    {
        ArgumentNullException.ThrowIfNull(output);
        try
        {
            output.Write(Format(DateTimeOffset.UtcNow, level, category, eventName, message, exception));
            output.Flush();
        }
        catch (Exception)
        {
            // Nothing is left to report it to.
        }
    }

    public static string LevelName(LogLevel level) => level switch
    {
        LogLevel.Trace => "trace",
        LogLevel.Debug => "debug",
        LogLevel.Information => "information",
        LogLevel.Warning => "warning",
        LogLevel.Error => "error",
        LogLevel.Critical => "critical",
        _ => "none",
    };

    // The writer refuses a lone surrogate, which a framework message could hold; it becomes U+FFFD, as in the audit
    // log.
    private static string Valid(string text)
    {
        if (!text.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
        {
            return text;
        }

        var builder = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                builder.Append(c).Append(text[i + 1]);
                i++;
            }
            else
            {
                builder.Append(char.IsSurrogate(c) ? '\uFFFD' : c);
            }
        }

        return builder.ToString();
    }
}
