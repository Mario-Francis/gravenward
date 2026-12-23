using System.Text.Json.Nodes;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Tests.Auditing;

// T13: the member sets of decision, completion and gateway_stop entries (sections 7.1, 7.2), the caller's forms, and
// lone surrogates replaced so the writer never refuses an entry (section 7.3).
public sealed class AuditEntriesTests
{
    private const string _policyHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    private const string _requestId = "01JFZ8Q6Y3S5V7X9A1C3E5G7J9";
    private const string _traceId = "4bf92f3577b34da6a3ce929d0e0e4736";

    [Fact]
    public void DecisionHasEveryMemberThatHasAValue()
    {
        var entry = AuditEntries.Decision(
            Decision(AuditCaller.SignedIn("entra", "a1b2", "c3d4", ["VendorSupport"], ["permits.read", "permits.write"]), isAllowed: false, "explicit_deny", "no-delete"),
            _policyHash);

        Assert.Equal(
            "caller,decision,method,operation,path,policy_hash,reason,request_id,route_id,rule_id,source_ip,trace_id,type",
            Members(entry));
        Assert.Equal("decision", Text(entry, "type"));
        Assert.Equal(_requestId, Text(entry, "request_id"));
        Assert.Equal(_traceId, Text(entry, "trace_id"));
        Assert.Equal("permits-soap", Text(entry, "route_id"));
        Assert.Equal("POST", Text(entry, "method"));
        Assert.Equal("/PermitService.asmx", Text(entry, "path"));
        Assert.Equal("DeletePermit", Text(entry, "operation"));
        Assert.Equal("10.0.4.17", Text(entry, "source_ip"));
        Assert.Equal("deny", Text(entry, "decision"));
        Assert.Equal("explicit_deny", Text(entry, "reason"));
        Assert.Equal("no-delete", Text(entry, "rule_id"));
        Assert.Equal(_policyHash, Text(entry, "policy_hash"));
        Assert.Equal(
            """{"issuer":"entra","sub":"a1b2","client":"c3d4","roles":["VendorSupport"],"scopes":["permits.read","permits.write"]}""",
            entry["caller"]!.ToJsonString());
    }

    [Fact]
    public void DecisionLeavesOutWhatIsNotKnown()
    {
        var entry = AuditEntries.Decision(
            new DecisionRecord { RequestId = _requestId, IsAllowed = false, Reason = "internal_error", Path = string.Empty },
            _policyHash);

        Assert.Equal("decision,policy_hash,reason,request_id,type", Members(entry));
    }

    // IDN-7 and the T08 deferral: a public allow is "anonymous"; a token with no subject is still a caller object.
    [Fact]
    public void CallerForms()
    {
        Assert.Null(AuditEntries.Caller(null));
        Assert.Equal("\"anonymous\"", AuditEntries.Caller(AuditCaller.Anonymous)!.ToJsonString());
        Assert.Equal("""{"issuer":"idp"}""", AuditEntries.Caller(AuditCaller.IssuerOnly("idp"))!.ToJsonString());
        Assert.Equal(
            """{"issuer":"idp","client":"portal-app","scopes":["records.read"]}""",
            AuditEntries.Caller(AuditCaller.SignedIn("idp", null, "portal-app", [], ["records.read"]))!.ToJsonString());
        Assert.Equal(
            """{"issuer":"idp"}""",
            AuditEntries.Caller(AuditCaller.SignedIn("idp", string.Empty, string.Empty, [], []))!.ToJsonString());
    }

    [Fact]
    public void CompletionHasItsMembers()
    {
        var entry = AuditEntries.Completion(new CompletionRecord
        {
            RequestId = _requestId,
            TraceId = _traceId,
            RouteId = "records",
            Method = "GET",
            Path = "/api/records/R-1",
            UpstreamStatus = 200,
            DurationMs = 12,
            Reason = "allowed",
        });

        Assert.Equal("duration_ms,method,path,reason,request_id,route_id,trace_id,type,upstream_status", Members(entry));
        Assert.Equal("completion", Text(entry, "type"));
        Assert.Equal(200, entry["upstream_status"]!.GetValue<int>());
        Assert.Equal(12, entry["duration_ms"]!.GetValue<long>());
    }

    [Fact]
    public void CompletionWithNoUpstreamResponseHasNoStatus()
    {
        var entry = AuditEntries.Completion(new CompletionRecord
        {
            RequestId = _requestId,
            RouteId = "records",
            Method = "GET",
            Path = "/api/records/slow",
            DurationMs = 3001,
            Reason = "upstream_timeout",
        });

        Assert.Equal("duration_ms,method,path,reason,request_id,route_id,type", Members(entry));
    }

    [Fact]
    public void GatewayStopHasOnlyItsType()
    {
        Assert.Equal("""{"type":"gateway_stop"}""", AuditEntries.GatewayStop().ToJsonString());
    }

    // A Fact rather than a Theory: a lone surrogate does not survive the serialization of theory data.
    [Fact]
    public void LoneSurrogatesAreReplaced()
    {
        (string Text, string Expected)[] cases =
        [
            ("plain", "plain"),
            ("a\ud800b", "a\ufffdb"),
            ("\udc00", "\ufffd"),
            ("\ud800", "\ufffd"),
            ("\ud800\ud800\udc00", "\ufffd\ud800\udc00"),
            ("\ud83d\ude00\udc00\ud83d", "\ud83d\ude00\ufffd\ufffd"),
            ("\uFFFE\uFDD0", "\uFFFE\uFDD0"),
        ];

        foreach (var (text, expected) in cases)
        {
            Assert.Equal(expected, AuditEntries.Clean(text));
        }
    }

    [Fact]
    public void LoneSurrogatesAreReplacedInEveryString()
    {
        var entry = AuditEntries.Decision(
            new DecisionRecord
            {
                RequestId = _requestId,
                Path = "/a\ud800",
                Operation = "Get\udc00",
                Caller = AuditCaller.SignedIn("idp", "u\ud800", "c\udc00", ["r\ud800"], ["s\udc00"]),
                IsAllowed = true,
                Reason = "allowed",
            },
            _policyHash);

        Assert.Equal("/a\ufffd", Text(entry, "path"));
        Assert.Equal("Get\ufffd", Text(entry, "operation"));
        var caller = entry["caller"]!.AsObject();
        Assert.Equal("u\ufffd", Text(caller, "sub"));
        Assert.Equal("c\ufffd", Text(caller, "client"));
        Assert.Equal("r\ufffd", caller["roles"]![0]!.GetValue<string>());
        Assert.Equal("s\ufffd", caller["scopes"]![0]!.GetValue<string>());
    }

    private static DecisionRecord Decision(AuditCaller caller, bool isAllowed, string reason, string ruleId) => new()
    {
        RequestId = _requestId,
        TraceId = _traceId,
        RouteId = "permits-soap",
        Method = "POST",
        Path = "/PermitService.asmx",
        Operation = "DeletePermit",
        Caller = caller,
        SourceIp = "10.0.4.17",
        IsAllowed = isAllowed,
        Reason = reason,
        RuleId = ruleId,
    };

    private static string Members(JsonObject entry) => string.Join(",", entry.Select(member => member.Key).Order(StringComparer.Ordinal));

    private static string Text(JsonObject entry, string name) => entry[name]!.GetValue<string>();
}
