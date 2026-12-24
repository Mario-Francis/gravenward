using System.Collections;
using Gravenward.Core.Policy;
using Gravenward.Gateway;
using Gravenward.Gateway.Logging;
using Gravenward.Gateway.Telemetry;
using Gravenward.Gateway.Tokens;

// OPS-5, before anything is loaded; plain text on stdout.
if (GatewayVersion.TryPrint(args, Console.Out))
{
    return 0;
}

// TEL-3: what is written before the host exists goes to stderr in the same JSON shape as every later line, and over
// OTLP too once the host is built. Every way the startup can stop is one of these lines and exit code 1, never the
// runtime's own text for an exception that escapes.
var startup = new StartupLog(Console.Error);

// Before the OpenTelemetry SDK first reads the environment, which is when the host is built.
SdkDiagnostics.Remove(startup);

// The policy file is checked before the host is built, so a broken file stops startup (POL-9).
var policyPath = Environment.GetEnvironmentVariable("GRAVENWARD_POLICY_PATH");
if (string.IsNullOrWhiteSpace(policyPath))
{
    policyPath = "/etc/gravenward/policy.yaml";
}

GatewayPolicy policy;
try
{
    policy = PolicyLoader.Load(policyPath);
}
catch (PolicyLoadException ex)
{
    startup.Write(LogLevel.Critical, "policy_error", $"policy error: {ex.Message}");
    return 1;
}

GatewaySettings settings;
try
{
    var variableNames = new List<string>();
    foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
    {
        if (variable.Key is string name)
        {
            variableNames.Add(name);
        }
    }

    settings = GatewaySettings.Read(Environment.GetEnvironmentVariable, variableNames);
}
catch (GatewaySettingsException ex)
{
    startup.Write(LogLevel.Critical, "config_error", $"config error: {ex.Message}");
    return 1;
}

if (IssuerSecurity.Check(policy, settings) is { } issuerProblem)
{
    startup.Write(LogLevel.Critical, "http_issuer_refused", issuerProblem);
    return 1;
}

if (settings.AllowHttpIssuers)
{
    startup.Write(LogLevel.Warning, "http_issuers_allowed", IssuerSecurity.HttpIssuersWarning);
}

// An exception's message can hold a setting's value, such as an OTLP header, so only its type is written (AUD-11).
WebApplication app;
try
{
    app = GatewayHost.Build(policy, settings);
}
catch (Exception ex)
{
    startup.Write(LogLevel.Critical, "startup_failed", "the gateway could not be started", ex);
    return 1;
}

startup.Replay(app.Services.GetService<TelemetryExport>()?.LoggerProvider);

try
{
    await app.RunAsync().ConfigureAwait(false);
}
catch (Exception ex)
{
    // Such as a port already in use. The host has stopped, and its logging has written what it had.
    startup.Write(LogLevel.Critical, "host_failed", "the gateway's host failed and the gateway stops", ex);
    return 1;
}

// Set to 1 when startup work in the background stops the gateway (IDN-11).
return Environment.ExitCode;
