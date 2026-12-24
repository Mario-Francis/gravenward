using Gravenward.Core.Policy;
using Gravenward.Gateway;
using Gravenward.Gateway.Logging;
using Gravenward.Gateway.Tokens;

// OPS-5, before anything is loaded; plain text on stdout.
if (GatewayVersion.TryPrint(args, Console.Out))
{
    return 0;
}

// TEL-3: what stops startup before the host exists goes to stderr in the same JSON shape as every later line.
const string startupCategory = "Gravenward.Gateway.Startup";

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
    JsonLogLine.Write(Console.Error, LogLevel.Critical, startupCategory, "policy_error", $"policy error: {ex.Message}");
    return 1;
}

GatewaySettings settings;
try
{
    settings = GatewaySettings.Read(Environment.GetEnvironmentVariable);
}
catch (GatewaySettingsException ex)
{
    JsonLogLine.Write(Console.Error, LogLevel.Critical, startupCategory, "config_error", $"config error: {ex.Message}");
    return 1;
}

if (IssuerSecurity.Check(policy, settings) is { } issuerProblem)
{
    JsonLogLine.Write(Console.Error, LogLevel.Critical, startupCategory, "http_issuer_refused", issuerProblem);
    return 1;
}

if (settings.AllowHttpIssuers)
{
    JsonLogLine.Write(
        Console.Error, LogLevel.Warning, startupCategory, "http_issuers_allowed", IssuerSecurity.HttpIssuersWarning);
}

var app = GatewayHost.Build(policy, settings);
await app.RunAsync().ConfigureAwait(false);

// Set to 1 when startup work in the background stops the gateway (IDN-11).
return Environment.ExitCode;
