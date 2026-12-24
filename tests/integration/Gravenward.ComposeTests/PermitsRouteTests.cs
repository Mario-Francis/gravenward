using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Gravenward.ComposeTests.Support;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.ComposeTests;

// T18, TST-2 against the Compose stack: the permits-soap route to LegacyPermits, whose only upstream is
// https://legacy-permits:8443, trusted through the throwaway CA of the certs service (RTE-7), so every answer from
// LegacyPermits here came over that TLS connection. DEMO-1's outcomes with the realm's users and the section 6.1
// rules: allowed, a missing role (no_matching_rule), the wrong operation (explicit_deny) and a SOAPAction that is not
// the Body operation (soap_action_mismatch, POL-6). IDN-6: the user token's claims are what the audit entry records.
public sealed class PermitsRouteTests
{
    [Fact]
    public async Task ContractorSubmitsAPermitAndReadsItsStatusOverHttps()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);

        var permitId = await SubmitAsync(stack, token);
        var reply = await AllowedAsync(stack, PermitsSoap.GetPermitStatus(permitId), token, "GetPermitStatus");

        Assert.Equal("Submitted", PermitsSoap.Value(reply, "Status"));
    }

    [Fact]
    public async Task ContractorWithoutTheVendorRoleGetsNoMatchingRule()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);

        await DeniedAsync(stack, PermitsSoap.GetPermit("P-1001"), token, "GetPermit", "no_matching_rule");
    }

    [Fact]
    public async Task ContractorDeletingAPermitGetsExplicitDeny()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);

        await DeniedAsync(stack, PermitsSoap.DeletePermit("P-1001"), token, "DeletePermit", "explicit_deny");
    }

    [Fact]
    public async Task SoapActionForAnotherOperationGetsSoapActionMismatch()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);

        // The Body asks for an operation the caller is allowed; the header names one it is not.
        await DeniedAsync(
            stack, PermitsSoap.GetPermitStatus("P-1001"), token, "DeletePermit", "soap_action_mismatch");
    }

    [Fact]
    public async Task VendorReadsAPermit()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Vendor, cancellationToken);

        var reply = await AllowedAsync(stack, PermitsSoap.GetPermit("P-1001"), token, "GetPermit");

        Assert.Equal("P-1001", PermitsSoap.Value(reply, "PermitId"));
    }

    [Fact]
    public async Task SupervisorDeletesAPermitTheContractorSubmitted()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var contractor = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);
        var supervisor = await Realm.UserTokenAsync(stack, Realm.Supervisor, cancellationToken);
        var permitId = await SubmitAsync(stack, contractor);

        var reply = await AllowedAsync(stack, PermitsSoap.DeletePermit(permitId), supervisor, "DeletePermit");

        Assert.Equal("true", PermitsSoap.Value(reply, "Deleted"));
    }

    // IDN-6: a client credentials token is allowed by its client ID (rule integration-read).
    [Fact]
    public async Task SyncAppReadsAPermitByItsClientId()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.SyncClient, cancellationToken);

        var reply = await AllowedAsync(stack, PermitsSoap.GetPermit("P-1002"), token, "GetPermit");

        Assert.Equal("P-1002", PermitsSoap.Value(reply, "PermitId"));
    }

    // IDN-6 and section 7.7 for a user token: the decision entry's caller holds the token's subject, client and roles.
    [Fact]
    public async Task UserTokenIsRecordedWithItsClaims()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = PermitsSoap.Request(PermitsSoap.SubmitPermit("Recorded Applicant"), token, "SubmitPermit");
        using var response = await client.SendAsync(request, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));

        var entries = await WaitForRequestAsync(stack, requestId, cancellationToken);

        var decision = Assert.Single(entries, entry => AuditCopy.Value(entry, "type") == "decision");
        Assert.Equal("allow", AuditCopy.Value(decision, "decision"));
        Assert.Equal("allowed", AuditCopy.Value(decision, "reason"));
        Assert.Equal("permits-soap", AuditCopy.Value(decision, "route_id"));
        Assert.Equal("portal-submit", AuditCopy.Value(decision, "rule_id"));
        Assert.Equal("SubmitPermit", AuditCopy.Value(decision, "operation"));
        var caller = Assert.IsType<JsonObject>(decision["caller"]);
        Assert.Equal(Realm.IssuerName, AuditCopy.Value(caller, "issuer"));
        Assert.Equal(Realm.Claim(token, "sub"), AuditCopy.Value(caller, "sub"));
        Assert.Equal(Realm.PortalClient, AuditCopy.Value(caller, "client"));
        Assert.Contains("ContractorPortal", AuditCopy.Items(caller, "roles").Split(','));
        var completion = Assert.Single(entries, entry => AuditCopy.Value(entry, "type") == "completion");
        Assert.Equal("200", completion["upstream_status"]?.ToJsonString());
    }

    private static async Task<string> SubmitAsync(ComposeStack stack, string token)
    {
        var applicant = string.Create(CultureInfo.InvariantCulture, $"Compose Applicant {Environment.TickCount64}");
        var reply = await AllowedAsync(stack, PermitsSoap.SubmitPermit(applicant), token, "SubmitPermit");
        Assert.Equal("Submitted", PermitsSoap.Value(reply, "Status"));
        return PermitsSoap.Value(reply, "PermitId")
            ?? throw new InvalidOperationException("The reply has no PermitId.");
    }

    private static async Task<string> AllowedAsync(
        ComposeStack stack, string operation, string token, string soapAction)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = PermitsSoap.Request(operation, token, soapAction);
        using var response = await client.SendAsync(request, cancellationToken);
        var reply = await response.Content.ReadAsStringAsync(cancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.OK, $"{soapAction} was answered {response.StatusCode}: {reply}");
        return reply;
    }

    private static async Task DeniedAsync(
        ComposeStack stack, string operation, string token, string soapAction, string reason)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = PermitsSoap.Request(operation, token, soapAction);
        using var response = await client.SendAsync(request, cancellationToken);
        await GatewayErrors.AssertAsync(response, HttpStatusCode.Forbidden, reason, cancellationToken);
    }

    // The completion entry is handed to the writer after the answer, so it may need a moment.
    private static async Task<IReadOnlyList<JsonObject>> WaitForRequestAsync(
        ComposeStack stack, string requestId, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (true)
        {
            var entries = (await AuditCopy.TakeAsync(stack, cancellationToken)).OfRequest(requestId);
            if (entries.Count >= 2 || DateTime.UtcNow > deadline)
            {
                return entries;
            }

            await Task.Delay(500, cancellationToken);
        }
    }
}
