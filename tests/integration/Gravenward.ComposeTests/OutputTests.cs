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
        var stack = await ComposeStack.RequireAsync();

        var logs = await stack.LogsAsync("gateway", TestContext.Current.CancellationToken);

        var records = ConsoleLog.Records(logs);
        Assert.Contains(records, record => (string?)record["event"] == "http_issuers_allowed"
            && (string?)record["level"] == "warning"
            && (string?)record["category"] == "Gravenward.Gateway.Startup");
    }

    [Fact]
    public async Task GatewayStartRecordsAllowHttpIssuers()
    {
        var stack = await ComposeStack.RequireAsync();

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
        var stack = await ComposeStack.RequireAsync();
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
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var secret = "compose-leak-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var reader = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        var tool = await Realm.ClientTokenAsync(stack, Realm.ToolClient, cancellationToken);
        var contractor = await Realm.UserTokenAsync(stack, Realm.Contractor, cancellationToken);
        var tampered = Realm.TamperSignature(contractor);
        var sent = new List<Sent>();
        using (var client = ComposeStack.Client(stack.Gateway))
        {
            sent.Add(await SendAsync(client, "/api/records/R-2001", reader, secret, HttpStatusCode.OK));
            sent.Add(await SendAsync(client, "/api/records/R-2001", tool, secret, HttpStatusCode.Unauthorized));
            sent.Add(await SendAsync(client, "/api/records/R-2001", tampered, secret, HttpStatusCode.Unauthorized));
            sent.Add(await SendAsync(client, "/api/records/echo/x", contractor, secret, HttpStatusCode.Forbidden));
            var soapTrace = NewTraceId();
            using var soap = PermitsSoap.Request(PermitsSoap.SubmitPermit("Leak Check"), contractor, "SubmitPermit");
            soap.Headers.TryAddWithoutValidation("traceparent", TraceParent(soapTrace));
            using var allowed = await client.SendAsync(soap, cancellationToken);
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
            sent.Add(new Sent(soapTrace, RequestId(allowed), Forwarded: true));
        }

        // Every request is traced, so the collector output is read only once it holds the span of each, and the audit
        // copy only once it holds the decision entry of each and the completion entry of each forwarded one.
        var collector = await WaitForCollectorAsync(
            stack, [.. sent.Select(request => request.TraceId)], cancellationToken);
        var audit = await WaitForEntriesAsync(stack, sent, cancellationToken);
        var gateway = await stack.LogsAsync("gateway", cancellationToken);

        foreach (var request in sent)
        {
            Assert.Contains(request.TraceId, collector, StringComparison.Ordinal);
            Assert.True(HasEntries(audit, request), $"The audit log lacks an entry of request {request.RequestId}.");
        }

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

    // A request the test sent: its trace ID, the X-Request-Id it was answered with, and whether it was forwarded.
    private sealed record Sent(string TraceId, string RequestId, bool Forwarded);

    // With a query value, a cookie and a trace of its own; forwarded when it was let through.
    private static async Task<Sent> SendAsync(
        HttpClient client, string path, string token, string secret, HttpStatusCode expected)
    {
        var traceId = NewTraceId();
        using var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri($"{path}?secret={secret}", UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);
        request.Headers.TryAddWithoutValidation("Cookie", $"session={secret}");
        request.Headers.TryAddWithoutValidation("traceparent", TraceParent(traceId));

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == expected, $"{path} was answered {response.StatusCode}, not {expected}");
        return new Sent(traceId, RequestId(response), Forwarded: expected == HttpStatusCode.OK);
    }

    private static string NewTraceId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    private static string TraceParent(string traceId) =>
        $"00-{traceId}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}-01";

    private static string RequestId(HttpResponseMessage response) =>
        Assert.Single(response.Headers.GetValues("X-Request-Id"));

    private static bool HasEntries(AuditCopy audit, Sent request)
    {
        var entries = audit.OfRequest(request.RequestId);
        return entries.Any(entry => AuditCopy.Value(entry, "type") == "decision")
            && (!request.Forwarded || entries.Any(entry => AuditCopy.Value(entry, "type") == "completion"));
    }

    // A completion entry is handed to the writer after the answer, so the last ones may need a moment.
    private static async Task<AuditCopy> WaitForEntriesAsync(
        ComposeStack stack, IReadOnlyList<Sent> sent, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (true)
        {
            var audit = await AuditCopy.TakeAsync(stack, cancellationToken);
            if (sent.All(request => HasEntries(audit, request)) || DateTime.UtcNow > deadline)
            {
                return audit;
            }

            await Task.Delay(500, cancellationToken);
        }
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
