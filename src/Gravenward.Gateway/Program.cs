using Gravenward.Core.Policy;

// Gateway host stub. Routing, token checks and audit are added in later tasks (T08, T13).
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

var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.AddSingleton(policy);
var app = builder.Build();
await app.RunAsync().ConfigureAwait(false);
return 0;
