using static Gravenward.Cli.Tests.CliRunner;

namespace Gravenward.Cli.Tests;

// POL-10: decisions printed by `gravenward policy test` on the sample policy (section 6.1).
public sealed class PolicyTestDecisionTests
{
    private const string _soap = "--policy {sample} --host permits.example.local --method POST --path /PermitService.asmx";
    private const string _records = "--policy {sample} --method GET";

    // Each section 6.1 rule, plus denies on both routes.
    public static TheoryData<string, string> SampleDecisions => new()
    {
        {
            _soap + " --soap-operation SubmitPermit --issuer keycloak --role ContractorPortal",
            """
            decision: allow
            reason: allowed
            status: 200
            route: permits-soap
            rule: portal-submit
            operation: SubmitPermit
            caller: keycloak
            """
        },
        {
            _soap + " --soap-operation GetPermitStatus --issuer entra --role ContractorPortal",
            """
            decision: allow
            reason: allowed
            status: 200
            route: permits-soap
            rule: portal-submit
            operation: GetPermitStatus
            caller: entra
            """
        },
        {
            _soap + " --soap-operation ListPermits --issuer keycloak --role VendorSupport",
            """
            decision: allow
            reason: allowed
            status: 200
            route: permits-soap
            rule: vendor-read
            operation: ListPermits
            caller: keycloak
            """
        },
        {
            _soap + " --soap-operation DeletePermit --issuer entra --role PermitsSupervisor",
            """
            decision: allow
            reason: allowed
            status: 200
            route: permits-soap
            rule: staff-delete
            operation: DeletePermit
            caller: entra
            """
        },
        // Deny wins (POL-3), even over staff-delete.
        {
            _soap + " --soap-operation DeletePermit --issuer entra --role PermitsSupervisor --role VendorSupport",
            """
            decision: deny
            reason: explicit_deny
            status: 403
            route: permits-soap
            rule: no-delete-for-apps
            operation: DeletePermit
            caller: entra
            """
        },
        {
            _soap + " --soap-operation GetPermit --issuer keycloak --client permits-sync-app",
            """
            decision: allow
            reason: allowed
            status: 200
            route: permits-soap
            rule: integration-read
            operation: GetPermit
            caller: keycloak
            """
        },
        // staff-delete needs the entra issuer.
        {
            _soap + " --soap-operation DeletePermit --issuer keycloak --role PermitsSupervisor",
            """
            decision: deny
            reason: no_matching_rule
            status: 403
            route: permits-soap
            operation: DeletePermit
            caller: keycloak
            """
        },
        {
            _soap + " --soap-operation GetPermit",
            """
            decision: deny
            reason: missing_token
            status: 401
            route: permits-soap
            operation: GetPermit
            """
        },
        {
            _records + " --path /api/records/health",
            """
            decision: allow
            reason: allowed
            status: 200
            route: records-rest
            rule: health
            caller: anonymous
            """
        },
        // IDN-7: a public rule never looks at the token.
        {
            _records + " --path /api/records/health --issuer keycloak --scope records.read",
            """
            decision: allow
            reason: allowed
            status: 200
            route: records-rest
            rule: health
            caller: anonymous
            """
        },
        {
            _records + " --path /api/records/R-2001 --issuer entra --scope records.read",
            """
            decision: allow
            reason: allowed
            status: 200
            route: records-rest
            rule: read-records
            caller: entra
            """
        },
        // --role and --scope repeat; any one listed value is enough (POL-5).
        {
            _records + " --path /api/records/R-2001 --issuer keycloak --scope records.write --scope records.read --role A --role B",
            """
            decision: allow
            reason: allowed
            status: 200
            route: records-rest
            rule: read-records
            caller: keycloak
            """
        },
        // POL-8: paths match case-insensitively by default.
        {
            _records + " --path /API/Records/R-2001 --issuer entra --scope records.read",
            """
            decision: allow
            reason: allowed
            status: 200
            route: records-rest
            rule: read-records
            caller: entra
            """
        },
        {
            _records + " --path /api/records/R-2001",
            """
            decision: deny
            reason: missing_token
            status: 401
            route: records-rest
            """
        },
        {
            _records + " --path /api/records/R-2001 --issuer keycloak --scope records.write",
            """
            decision: deny
            reason: no_matching_rule
            status: 403
            route: records-rest
            caller: keycloak
            """
        },
        // The method is compared as given: get is not GET, so the public rule does not match.
        {
            "--policy {sample} --method get --path /api/records/health",
            """
            decision: deny
            reason: missing_token
            status: 401
            route: records-rest
            """
        },
        {
            "--policy {sample} --method POST --path /api/records/R-2001 --issuer entra --scope records.read",
            """
            decision: deny
            reason: no_matching_rule
            status: 403
            route: records-rest
            caller: entra
            """
        },
    };

    // POL-7 on the given path, which is taken as already decoded.
    public static TheoryData<string, string> RejectedPaths => new()
    {
        { _records + " --path /api/records/../x", "records-rest" },
        { _records + " --path /api/records/./x", "records-rest" },
        { _records + " --path /api/records//x", "records-rest" },
        { _records + " --path /api/records/x.", "records-rest" },
        { _records + " --path /api/records/a;x=1", "records-rest" },
        { _records + " --path /api/records/a%2e%2e", "records-rest" },
        { _records + " --path /api/records/a\\b", "records-rest" },
        { _records + " --path /api/records/x::$DATA", "records-rest" },
        { _records + " --path /api/records/ADMINI~1", "records-rest" },
        { "--policy {sample} --host permits.example.local --method POST --path /PermitService.asmx/a/../b --soap-operation GetPermit", "permits-soap" },
    };

    [Theory]
    [MemberData(nameof(SampleDecisions))]
    public void SampleDecisionIsPrinted(string arguments, string expected)
    {
        var result = PolicyTest(arguments);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(Text(expected), result.Stdout);
        Assert.Equal(PolicyTestCommand.CaFilesNote + Environment.NewLine, result.Stderr);
    }

    [Theory]
    [MemberData(nameof(RejectedPaths))]
    public void RejectedPathIsPrintedAsADeny(string arguments, string route)
    {
        var result = PolicyTest(arguments + " --issuer entra --scope records.read");

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(Text($"""
            decision: deny
            reason: path_rejected
            status: 400
            route: {route}
            """), result.Stdout);
    }

    // Section 6.2 host rules on --host: the port and one trailing dot are removed, then the name is compared.
    [Theory]
    [InlineData("permits.example.local:8443")]
    [InlineData("PERMITS.example.local")]
    [InlineData("permits.example.local.")]
    public void HostIsNormalizedLikeTheGateway(string host)
    {
        var result = PolicyTest(
            $"--policy {{sample}} --host {host} --method POST --path /PermitService.asmx --soap-operation SubmitPermit --issuer keycloak --role ContractorPortal");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("rule: portal-submit", result.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("a..b")]
    [InlineData("permits.example.local..")]
    [InlineData("permits.example.local:http")]
    [InlineData("[::1")]
    [InlineData("-bad.example")]
    public void InvalidHostIsPrintedAsADeny(string host)
    {
        var result = PolicyTest($"--policy {{sample}} --host {host} --method GET --path /api/records/health");

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(Text("""
            decision: deny
            reason: invalid_host
            status: 400
            """), result.Stdout);
    }

    [Fact]
    public void EmptyHostIsPrintedAsInvalidHost()
    {
        var result = Run(new List<string> { "policy", "test", "--policy", SamplePolicy, "--host", "", "--method", "GET", "--path", "/api/records/health" });

        Assert.Equal(0, result.ExitCode);
        Assert.StartsWith(Text("""
            decision: deny
            reason: invalid_host
            """), result.Stdout, StringComparison.Ordinal);
    }

    // Without --host the host is localhost, which matches only routes without match.host.
    [Fact]
    public void DefaultHostReachesOnlyHostlessRoutes()
    {
        var records = PolicyTest("--policy {sample} --method GET --path /api/records/health");
        var permits = PolicyTest("--policy {sample} --method POST --path /PermitService.asmx --soap-operation GetPermit");

        Assert.Contains("route: records-rest", records.Stdout, StringComparison.Ordinal);
        Assert.Equal(0, permits.ExitCode);
        Assert.Equal(Text("""
            decision: deny
            reason: no_route
            status: 404
            """), permits.Stdout);
    }

    [Fact]
    public void OtherHostStillReachesHostlessRoutes()
    {
        var result = PolicyTest("--policy {sample} --host permits.example.local --method GET --path /api/records/health");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("rule: health", result.Stdout, StringComparison.Ordinal);
    }

    // The non-POST check of POL-6 needs no body, so a GET on a SOAP route is refused as by the gateway.
    [Fact]
    public void NonPostOnASoapRouteIsInvalid()
    {
        var result = PolicyTest(
            "--policy {sample} --host permits.example.local --method GET --path /PermitService.asmx --soap-operation GetPermit --issuer keycloak --client permits-sync-app");

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(Text("""
            decision: deny
            reason: invalid_soap_request
            status: 400
            route: permits-soap
            """), result.Stdout);
    }

    [Fact]
    public void SoapOperationIsCaseSensitive()
    {
        var result = PolicyTest(_soap + " --soap-operation getpermit --issuer keycloak --client permits-sync-app");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("reason: no_matching_rule", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void JsonHasTheSameFields()
    {
        var result = PolicyTest(_soap + " --soap-operation SubmitPermit --issuer keycloak --role ContractorPortal --json");

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(
            """{"decision":"allow","reason":"allowed","status":200,"route":"permits-soap","rule":"portal-submit","operation":"SubmitPermit","caller":"keycloak"}"""
                + Environment.NewLine,
            result.Stdout);
    }

    [Theory]
    [InlineData(
        _records + " --path /api/records/health --json",
        """{"decision":"allow","reason":"allowed","status":200,"route":"records-rest","rule":"health","caller":"anonymous"}""")]
    [InlineData(
        _records + " --path /api/records/R-2001 --json",
        """{"decision":"deny","reason":"missing_token","status":401,"route":"records-rest"}""")]
    [InlineData(
        _soap + " --soap-operation DeletePermit --issuer keycloak --role VendorSupport --json",
        """{"decision":"deny","reason":"explicit_deny","status":403,"route":"permits-soap","rule":"no-delete-for-apps","operation":"DeletePermit","caller":"keycloak"}""")]
    [InlineData(
        "--json --policy {sample} --host a..b --method GET --path /api/records/health",
        """{"decision":"deny","reason":"invalid_host","status":400}""")]
    public void JsonLeavesOutFieldsWithoutAValue(string arguments, string expected)
    {
        var result = PolicyTest(arguments);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(expected + Environment.NewLine, result.Stdout);
    }

    // The output names the deciding rule, never the caller's subject or client.
    [Fact]
    public void SubjectAndClientAreNeverPrinted()
    {
        const string arguments = _soap + " --soap-operation GetPermit --issuer keycloak --sub subject-7f3a --client permits-sync-app";

        var text = PolicyTest(arguments);
        var json = PolicyTest(arguments + " --json");

        Assert.Contains("rule: integration-read", text.Stdout, StringComparison.Ordinal);
        foreach (var output in new[] { text.Stdout, text.Stderr, json.Stdout, json.Stderr })
        {
            Assert.DoesNotContain("subject-7f3a", output, StringComparison.Ordinal);
            Assert.DoesNotContain("permits-sync-app", output, StringComparison.Ordinal);
        }
    }

    private static string Text(string lines) => lines.ReplaceLineEndings(Environment.NewLine) + Environment.NewLine;
}
