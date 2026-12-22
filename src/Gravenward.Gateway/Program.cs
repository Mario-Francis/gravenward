using Gravenward.Core.Policy;
using Gravenward.Gateway;
using Gravenward.Gateway.Tokens;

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
    Console.Error.WriteLine($"gravenward: policy error: {ex.Message}");
    return 1;
}

GatewaySettings settings;
try
{
    settings = GatewaySettings.Read(Environment.GetEnvironmentVariable);
}
catch (GatewaySettingsException ex)
{
    Console.Error.WriteLine($"gravenward: config error: {ex.Message}");
    return 1;
}

if (IssuerSecurity.Check(policy, settings) is { } issuerProblem)
{
    Console.Error.WriteLine($"gravenward: {issuerProblem}");
    return 1;
}

if (settings.AllowHttpIssuers)
{
    Console.Error.WriteLine($"gravenward: {IssuerSecurity.HttpIssuersWarning}");
}

var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.AddSingleton(policy);
builder.Services.AddGravenwardTokens(policy, settings);
var app = builder.Build();
await app.RunAsync().ConfigureAwait(false);

// Set to 1 when startup work in the background stops the gateway (IDN-11).
return Environment.ExitCode;
