using System.Globalization;
using System.Text.Json;
using Gravenward.Audit.Writing;

namespace Gravenward.Cli.Verify;

/// <summary>
/// The fields of one entry that the chain check reads (sections 7.2, 7.6). Every entry the writer makes has the common
/// ones; the rest are null when absent or of another type.
/// </summary>
internal sealed class EntryFields
{
    private EntryFields(long seq, string hash, string prevHash, string instanceId, string type, string timestamp)
    {
        Seq = seq;
        Hash = hash;
        PrevHash = prevHash;
        InstanceId = instanceId;
        Type = type;
        Timestamp = timestamp;
    }

    public long Seq { get; }

    public string Hash { get; }

    public string PrevHash { get; }

    public string InstanceId { get; }

    public string Type { get; }

    public string Timestamp { get; }

    /// <summary><c>ts</c> as a time, or null when it does not read as one.</summary>
    public DateTimeOffset? Time { get; private init; }

    public string? OldFile { get; private init; }

    public string? OldLastHash { get; private init; }

    public string? Reason { get; private init; }

    public long? LastSyncedSeq { get; private init; }

    public string? PartialFile { get; private init; }

    public bool IsFileRotated => string.Equals(Type, AuditFields.FileRotated, StringComparison.Ordinal);

    public bool IsFsyncFailedRecovery =>
        string.Equals(Type, AuditFields.ChainRecovered, StringComparison.Ordinal)
        && string.Equals(Reason, AuditFields.FsyncFailedReason, StringComparison.Ordinal);

    /// <summary>The entry's seq when it is a whole number of at least 0, for a report on a line that fails a check.</summary>
    public static long? ReadSeq(JsonElement entry) => TryGetSeq(entry, AuditFields.Seq, out var seq) ? seq : null;

    /// <summary>
    /// Reads only <c>seq</c>, and whether <c>type</c> is <c>chain_recovered</c>, from a line whose top-level
    /// <c>instance_id</c> is <paramref name="instanceId"/>, or is any string when that is null, without the canonical form
    /// and hash checks, so that a look ahead runs those only on lines that could matter. False when the line does not read
    /// as such an object. A line with a repeated member can read here as another entry, but it fails the full check that
    /// follows.
    /// </summary>
    public static bool TryPeek(ReadOnlySpan<byte> line, string? instanceId, out long seq, out bool isChainRecovered)
    {
        seq = -1;
        isChainRecovered = false;
        var sameInstance = false;
        var reader = new Utf8JsonReader(line);
        try
        {
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals(AuditFields.Seq))
                {
                    reader.Read();
                    if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt64(out var value) && value >= 0)
                    {
                        seq = value;
                    }
                }
                else if (reader.ValueTextEquals(AuditFields.Type))
                {
                    reader.Read();
                    isChainRecovered = reader.TokenType == JsonTokenType.String && reader.ValueTextEquals(AuditFields.ChainRecovered);
                }
                else if (reader.ValueTextEquals(AuditFields.InstanceId))
                {
                    reader.Read();
                    sameInstance = reader.TokenType == JsonTokenType.String && (instanceId is null || reader.ValueTextEquals(instanceId));
                }
                else
                {
                    reader.Read();
                }

                // An object or array value is passed over whole.
                reader.Skip();
            }

            if (reader.TokenType != JsonTokenType.EndObject)
            {
                return false;
            }
        }
        catch (JsonException)
        {
            return false;
        }

        return seq >= 0 && sameInstance;
    }

    /// <summary>False, with the first common field that is missing or of the wrong type, when one is.</summary>
    public static bool TryRead(JsonElement entry, out EntryFields? fields, out string? missing)
    {
        fields = null;
        missing = null;
        if (!TryGetSeq(entry, AuditFields.Seq, out var seq))
        {
            missing = AuditFields.Seq;
        }
        else if (!TryGetString(entry, AuditFields.Hash, out var hash))
        {
            missing = AuditFields.Hash;
        }
        else if (!TryGetString(entry, AuditFields.PrevHash, out var prevHash))
        {
            missing = AuditFields.PrevHash;
        }
        else if (!TryGetString(entry, AuditFields.InstanceId, out var instanceId))
        {
            missing = AuditFields.InstanceId;
        }
        else if (!TryGetString(entry, AuditFields.Type, out var type))
        {
            missing = AuditFields.Type;
        }
        else if (!TryGetString(entry, AuditFields.Timestamp, out var timestamp))
        {
            missing = AuditFields.Timestamp;
        }
        else
        {
            fields = new EntryFields(seq, hash, prevHash, instanceId, type, timestamp)
            {
                Time = DateTimeOffset.TryParse(
                    timestamp,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var time)
                    ? time
                    : null,
                OldFile = StringOrNull(entry, AuditFields.OldFile),
                OldLastHash = StringOrNull(entry, AuditFields.OldLastHash),
                Reason = StringOrNull(entry, AuditFields.Reason),
                LastSyncedSeq = TryGetSeq(entry, AuditFields.LastSyncedSeq, out var lastSynced) ? lastSynced : null,
                PartialFile = StringOrNull(entry, AuditFields.PartialFile),
            };
            return true;
        }

        return false;
    }

    private static bool TryGetSeq(JsonElement entry, string name, out long value)
    {
        value = 0;
        return entry.TryGetProperty(name, out var member)
            && member.ValueKind == JsonValueKind.Number
            && member.TryGetInt64(out value)
            && value >= 0;
    }

    private static bool TryGetString(JsonElement entry, string name, out string value)
    {
        value = string.Empty;
        if (!entry.TryGetProperty(name, out var member) || member.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = member.GetString()!;
        return true;
    }

    private static string? StringOrNull(JsonElement entry, string name) =>
        TryGetString(entry, name, out var value) ? value : null;
}
