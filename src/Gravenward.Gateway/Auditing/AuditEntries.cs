using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Auditing;

/// <summary>
/// The member sets of <c>decision</c>, <c>completion</c>, <c>gateway_stop</c> and <c>anchor_emitted</c> entries
/// (sections 7.1, 7.2); the writer adds the common fields. A member with no value, or an empty string, is left out
/// (section 7.3). Every string has its unpaired surrogates replaced with U+FFFD first, so caller-supplied text can
/// never make the writer refuse an entry.
/// </summary>
internal static class AuditEntries
{
    public const string DecisionType = "decision";
    public const string CompletionType = "completion";
    public const string Allow = "allow";
    public const string Deny = "deny";

    /// <summary>The <c>caller</c> of a public allow (IDN-7).</summary>
    public const string Anonymous = "anonymous";

    public static JsonObject Decision(DecisionRecord decision, string policyHash)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentException.ThrowIfNullOrEmpty(policyHash);
        var entry = new JsonObject { [AuditFields.Type] = DecisionType };
        AddText(entry, "request_id", decision.RequestId);
        AddText(entry, "trace_id", decision.TraceId);
        AddText(entry, "route_id", decision.RouteId);
        AddText(entry, "method", decision.Method);
        AddText(entry, "path", decision.Path);
        AddText(entry, "operation", decision.Operation);
        if (Caller(decision.Caller) is { } caller)
        {
            entry["caller"] = caller;
        }

        AddText(entry, "source_ip", decision.SourceIp);
        entry["decision"] = decision.IsAllowed ? Allow : Deny;
        AddText(entry, "reason", decision.Reason);
        AddText(entry, "rule_id", decision.RuleId);
        entry["policy_hash"] = policyHash;
        return entry;
    }

    public static JsonObject Completion(CompletionRecord completion)
    {
        ArgumentNullException.ThrowIfNull(completion);
        var entry = new JsonObject { [AuditFields.Type] = CompletionType };
        AddText(entry, "request_id", completion.RequestId);
        AddText(entry, "trace_id", completion.TraceId);
        AddText(entry, "route_id", completion.RouteId);
        AddText(entry, "method", completion.Method);
        AddText(entry, "path", completion.Path);
        AddText(entry, "operation", completion.Operation);
        if (completion.UpstreamStatus is { } status)
        {
            entry["upstream_status"] = status;
        }

        entry["duration_ms"] = completion.DurationMs;
        AddText(entry, "reason", completion.Reason);
        return entry;
    }

    public static JsonObject GatewayStop() => new() { [AuditFields.Type] = AuditFields.GatewayStop };

    /// <summary>ANC-4: the anchor just emitted, naming the entry it anchors.</summary>
    public static JsonObject AnchorEmitted(AuditSyncPoint anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        return new JsonObject
        {
            [AuditFields.Type] = AuditFields.AnchorEmitted,
            [AuditFields.AnchorSeq] = anchor.Seq,
            [AuditFields.AnchorHash] = anchor.Hash,
            [AuditFields.AnchorTs] = anchor.Timestamp,
        };
    }

    /// <summary>
    /// The one place that turns a caller into its audit form: <c>"anonymous"</c>, or an object of <c>issuer</c>,
    /// <c>sub</c>, <c>client</c>, <c>roles</c> and <c>scopes</c>, each left out when it has no value.
    /// </summary>
    internal static JsonNode? Caller(AuditCaller? caller)
    {
        if (caller is null)
        {
            return null;
        }

        if (caller.IsAnonymous)
        {
            return JsonValue.Create(Anonymous);
        }

        var entry = new JsonObject();
        AddText(entry, "issuer", caller.Issuer);
        AddText(entry, "sub", caller.Subject);
        AddText(entry, "client", caller.Client);
        AddList(entry, "roles", caller.Roles);
        AddList(entry, "scopes", caller.Scopes);
        return entry;
    }

    /// <summary>Replaces every unpaired UTF-16 surrogate with U+FFFD; a string without one is returned as it is.</summary>
    internal static string Clean(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var first = FirstLoneSurrogate(text, 0);
        if (first < 0)
        {
            return text;
        }

        var chars = text.ToCharArray();
        for (var i = first; i >= 0; i = FirstLoneSurrogate(text, i + 1))
        {
            chars[i] = '\uFFFD';
        }

        return new string(chars);
    }

    private static int FirstLoneSurrogate(string text, int start)
    {
        for (var i = start; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                return i;
            }
        }

        return -1;
    }

    private static void AddText(JsonObject entry, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            entry[name] = Clean(value);
        }
    }

    private static void AddList(JsonObject entry, string name, IReadOnlyList<string> values)
    {
        if (values.Count == 0)
        {
            return;
        }

        var list = new JsonArray();
        foreach (var value in values)
        {
            list.Add(Clean(value));
        }

        entry[name] = list;
    }
}
