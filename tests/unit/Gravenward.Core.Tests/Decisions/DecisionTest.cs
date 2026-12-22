using System.Text;
using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Core.Tests.Soap;

namespace Gravenward.Core.Tests.Decisions;

internal static class DecisionTest
{
    public const string AnyHost = "gateway.example.test";
    public const string SoapPath = "/PermitService.asmx";

    public static GatewayPolicy LoadPolicy(string yaml) => PolicyLoader.Parse(yaml, "test-policy.yaml");

    public static DecisionEngine Engine(string yaml) => new(LoadPolicy(yaml));

    // Roles and scopes are space-separated; an empty client means none.
    public static Caller User(string roles = "", string scopes = "", string client = "", string issuer = "idp") =>
        new(issuer, "user-1", client.Length == 0 ? null : client, Split(roles), Split(scopes));

    public static DecisionRequest Http(string method, string path, string host = AnyHost) =>
        new() { Host = host, Method = method, Path = path };

    public static Task<Decision> DecideAsync(DecisionEngine engine, DecisionRequest request, ICallerAuthenticator authenticator) =>
        engine.DecideAsync(request, authenticator, TestContext.Current.CancellationToken);

    public static async Task<Decision> DecideSoapAsync(
        DecisionEngine engine,
        ICallerAuthenticator authenticator,
        string xml,
        string? soapAction = null,
        string method = "POST",
        string? contentType = SoapTestRequest.Soap11ContentType,
        string host = AnyHost)
    {
        await using var body = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        var request = new DecisionRequest
        {
            Host = host,
            Method = method,
            Path = SoapPath,
            ContentType = contentType,
            SoapAction = soapAction,
            Body = body,
        };
        return await engine.DecideAsync(request, authenticator, TestContext.Current.CancellationToken);
    }

    public static string Operation(string name) => SoapTestRequest.Envelope11($"""<m:{name} xmlns:m="urn:permits"/>""");

    public static void AssertAllowed(string expectedRuleId, Decision decision)
    {
        Assert.True(decision.IsAllowed);
        Assert.Equal("allowed", decision.Reason);
        Assert.Equal(200, decision.StatusCode);
        Assert.Equal(expectedRuleId, decision.Rule?.Id);
    }

    public static void AssertDenied(string expectedReason, int expectedStatus, Decision decision)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(expectedReason, decision.Reason);
        Assert.Equal(expectedStatus, decision.StatusCode);
    }

    // Expected outcome as written in a test row: "allowed" with a rule ID, or a 403 reason with an optional rule ID.
    public static void AssertRow(string expectedReason, string expectedRuleId, Decision decision)
    {
        if (expectedReason == "allowed")
        {
            AssertAllowed(expectedRuleId, decision);
            return;
        }

        AssertDenied(expectedReason, 403, decision);
        Assert.Equal(expectedRuleId.Length == 0 ? null : expectedRuleId, decision.Rule?.Id);
    }

    private static string[] Split(string values) => values.Split(' ', StringSplitOptions.RemoveEmptyEntries);
}
