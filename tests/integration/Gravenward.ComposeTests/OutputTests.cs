using System.Net;
using System.Security.Cryptography;
using Gravenward.ComposeTests.Support;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.ComposeTests;

// T18, TST-2 against the Compose stack: what the gateway wrote, read from outside. IDN-12: the startup warning in
// `docker compose logs gateway`, and allow_http_issuers in the run's gateway_start (audit copy by `docker compose cp`).
// TEL-3: every console line is JSON. ANC-3, TEL-1: the collector printed an anchor of this gateway's instance and
// the span of a traced request. IDN-8, AUD-11: no part of any token sent, nor a query or cookie value, is in the
// gateway's console output, the collector's output or the audit log.
public sealed class OutputTests
{
    private static readonly TimeSpan _exportTimeout = TimeSpan.FromSeconds(120);

    [Fact]
    public async Task GatewayLogsTheHttpIssuersWarningAsJson()
    {
        var stack = ComposeStack.Require();

        var logs = await stack.LogsAsync("gateway", TestContext.Current.CancellationToken);

        var records = ConsoleLog.Records(logs);
        Assert.Contains(records, record => (string?)record["event"] == "http_issuers_allowed"
            && (string?)record["level"] == "warning"
            && (string?)record["category"] == "Gravenward.Gateway.Startup");
    }

    [Fact]
    public async Task GatewayStartRecordsAllowHttpIssuers()
    {
        var stack = ComposeStack.Require();

        var audit = await AuditCopy.TakeAsync(stack, TestContext.Current.CancellationToken);

        Assert.Equal("chain_start", AuditCopy.Value(audit.Entries[0], "type"));
        var gatewayStart = audit.Entries.Last(entry => AuditCopy.Value(entry, "type") == "gateway_start");
        Assert.Equal("true", gatewayStart["allow_http_issuers"]?.ToJsonString());
        Assert.Matches("^[0-9a-f]{64}$", AuditCopy.Value(gatewayStart, "policy_hash") ?? string.Empty);
        Assert.False(string.IsNullOrEmpty(AuditCopy.Value(gatewayStart, "version")));
        Assert.Equal(audit.InstanceId, AuditCopy.Value(gatewayStart, "instance_id"));
    }

    [Fact]
    public async Task CollectorPrintsAnAnchorOfThisInstanceAndTheSpanOfATracedRequest()
    {
        var stack = ComposeStack.Require();
        var cancellationToken = TestContext.Current.CancellationToken;
        var traceId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        using (var client = ComposeStack.Client(stack.Gateway))
        using (var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri("/api/records/health", UriKind.Relative)))
        {
            request.Headers.TryAddWithoutValidation("traceparent", $"00-{traceId}-a3ce929d0e0e4736-01");
            using var response = await client.SendAsync(request, cancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        var instanceId = (await AuditCopy.TakeAsync(stack, cancellationToken)).InstanceId;
        var anchor = $"instance_id: Str({instanceId})";

        var output = await WaitForCollectorAsync(
            stack, [traceId, anchor, "gravenward.audit.anchor"], cancellationToken);

        Assert.Contains(traceId, output, StringComparison.Ordinal);
        Assert.Contains("gravenward.audit.anchor", output, StringComparison.Ordinal);
        Assert.Contains(anchor, output, StringComparison.Ordinal);
        Assert.Contains("ResourceSpans #", output, StringComparison.Ordinal);
        Assert.Contains("ResourceMetrics #", output, StringComparison.Ordinal);
        Assert.Contains("gravenward.requests", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NoTokenTextOrQueryValueIsInTheLogsTheCollectorOutputOrTheAuditLog()
    {
        var stack = ComposeStack.Require();
        var cancellationToken = TestContext.Current.CancellationToken;
        var secret = "compose-leak-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var reader = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        var tool = await Realm.ClientTokenAsync(stack, Realm.ToolClient, cancellationToken);
        var contractor = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);
        var tampered = Realm.TamperSignature(contractor);
        var traceId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        using (var client = ComposeStack.Client(stack.Gateway))
        {
            await SendAsync(client, "/api/records/R-2001", reader, secret, HttpStatusCode.OK, traceId);
            await SendAsync(client, "/api/records/R-2001", tool, secret, HttpStatusCode.Unauthorized);
            await SendAsync(client, "/api/records/R-2001", tampered, secret, HttpStatusCode.Unauthorized);
            await SendAsync(client, "/api/records/echo/x", contractor, secret, HttpStatusCode.Forbidden);
            using var soap = PermitsSoap.Request(PermitsSoap.SubmitPermit("Leak Check"), contractor, "SubmitPermit");
            using var allowed = await client.SendAsync(soap, cancellationToken);
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }

        // The traced request's span is exported after the others were answered, so by then the rest is out too.
        var collector = await WaitForCollectorAsync(stack, [traceId], cancellationToken);
        var gateway = await stack.LogsAsync("gateway", cancellationToken);
        var audit = await AuditCopy.TakeAsync(stack, cancellationToken);

        Assert.Contains(traceId, collector, StringComparison.Ordinal);
        Assert.NotEmpty(ConsoleLog.Records(gateway));
        var outputs = new[]
        {
            (Text: gateway, Where: "the gateway's console"),
            (Text: collector, Where: "the collector's output"),
            (Text: audit.Text, Where: "the audit log"),
        };
        foreach (var (text, where) in outputs)
        {
            Assert.False(text.Contains(secret, StringComparison.Ordinal), $"{where} holds the query or cookie value");
            foreach (var token in new[] { reader, tool, contractor, tampered })
            {
                foreach (var part in token.Split('.'))
                {
                    Assert.False(text.Contains(part, StringComparison.Ordinal), $"{where} holds part of a token");
                }
            }
        }
    }

    // With a query value and a cookie; traced when a trace ID is given.
    private static async Task SendAsync(
        HttpClient client, string path, string token, string secret, HttpStatusCode expected, string? traceId = null)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri($"{path}?secret={secret}", UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);
        request.Headers.TryAddWithoutValidation("Cookie", $"session={secret}");
        if (traceId is not null)
        {
            request.Headers.TryAddWithoutValidation("traceparent", $"00-{traceId}-b7ad6b7169203331-01");
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == expected, $"{path} was answered {response.StatusCode}, not {expected}");
    }

    // The collector prints what it gets as it gets it; spans leave the gateway in batches, every 5 s by default.
    private static async Task<string> WaitForCollectorAsync(
        ComposeStack stack, IReadOnlyList<string> expected, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + _exportTimeout;
        while (true)
        {
            var output = await stack.LogsAsync("otel-collector", cancellationToken);
            if (expected.All(text => output.Contains(text, StringComparison.Ordinal)) || DateTime.UtcNow > deadline)
            {
                return output;
            }

            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
        }
    }
}
