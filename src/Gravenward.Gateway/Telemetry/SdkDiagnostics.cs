using System.Collections;
using Gravenward.Gateway.Logging;

namespace Gravenward.Gateway.Telemetry;

/// <summary>
/// TEL-3, AUD-11: the OpenTelemetry SDK's own diagnostics write plain text, to stdout or stderr, or to a file whose
/// preamble lists the <c>OTEL_</c> variables and can name the endpoint. The settings that turn them on are removed from
/// the process's environment before the SDK first reads it, and each is named, never with its value, in one warning.
/// The SDK reads its settings through its configuration, whose keys ignore case and where <c>__</c> stands for
/// <c>:</c>, so every spelling is removed: <c>OTEL_DOTNET_SELF_DIAGNOSTICS_*</c>, <c>OTEL_LOG_LEVEL</c> and the
/// <c>OpenTelemetry:SelfDiagnostics</c> section.
/// </summary>
internal static class SdkDiagnostics
{
    public const string EventName = "otel_diagnostics_ignored";

    private const string _variablePrefix = "OTEL_DOTNET_SELF_DIAGNOSTICS_";
    private const string _logLevelVariable = "OTEL_LOG_LEVEL";
    private const string _section = "OpenTelemetry:SelfDiagnostics";

    /// <summary>Whether a variable of this name would set the SDK's own diagnostics.</summary>
    public static bool IsDiagnosticsSetting(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var key = name.Replace("__", ":", StringComparison.Ordinal);
        return key.StartsWith(_variablePrefix, StringComparison.OrdinalIgnoreCase)
            || key.Equals(_logLevelVariable, StringComparison.OrdinalIgnoreCase)
            || key.Equals(_section, StringComparison.OrdinalIgnoreCase)
            || key.StartsWith(_section + ":", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Removes every such variable from the process's environment, in name order, and writes a warning for each.
    /// Returns the names removed.
    /// </summary>
    public static IReadOnlyList<string> Remove(StartupLog log)
    {
        ArgumentNullException.ThrowIfNull(log);
        var names = new List<string>();
        foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
        {
            if (variable.Key is string name && IsDiagnosticsSetting(name))
            {
                names.Add(name);
            }
        }

        names.Sort(StringComparer.Ordinal);
        foreach (var name in names)
        {
            Environment.SetEnvironmentVariable(name, null);
            log.Write(
                LogLevel.Warning,
                EventName,
                $"{name} is ignored and was removed: the OpenTelemetry SDK's own diagnostics would write lines that "
                    + "are not JSON and could name the endpoint (TEL-3)");
        }

        return names;
    }
}
