using System.Globalization;
using System.Text.Json;
using System.Text.Unicode;
using Gravenward.Audit.Writing;

namespace Gravenward.Cli.Verify;

/// <summary>One anchor (ANC-2) from an export file, and the line of the file it came from.</summary>
internal sealed record Anchor(string InstanceId, long Seq, string Hash, long Line);

/// <summary>An anchors file that cannot be used: unreadable, or a line without what an anchor needs.</summary>
internal sealed class AnchorFileException : Exception
{
    public AnchorFileException()
        : base("the anchors file cannot be used")
    {
    }

    public AnchorFileException(string message)
        : base(message)
    {
    }

    public AnchorFileException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// VER-3: reads anchors exported from the monitoring system, as JSON Lines in UTF-8 with <c>instance_id</c>, <c>seq</c>
/// and <c>hash</c> at the top level of each line (ANC-2). Other members, <c>ts</c> and <c>gateway_version</c> among them,
/// are not used. Blank lines are skipped, a byte order mark and CRLF line ends are accepted, and an anchor repeated with
/// the same seq and hash (ANC-5 emits the newest one again) counts once. An instance ID that reads as a UUID is taken
/// in lowercase, as the gateway writes it, since an export may have changed its case.
/// </summary>
internal static class AnchorFile
{
    private const int _hashLength = 64;

    // Far more than an anchor needs; a longer line is not an anchor.
    private const int _maxLineBytes = 64 * 1024;

    private static readonly byte[] _byteOrderMark = [0xEF, 0xBB, 0xBF];

    public static List<Anchor> Load(string path)
    {
        var anchors = new List<Anchor>();
        var seen = new HashSet<(string, long, string)>();
        using var reader = new LogLineReader(path, 0, _maxLineBytes);
        long lineNumber = 0;
        for (var kind = reader.Next(); kind != LogLineKind.End; kind = reader.Next())
        {
            lineNumber++;
            if (kind == LogLineKind.TooLong || reader.Length > _maxLineBytes)
            {
                throw new AnchorFileException(LineProblem(
                    lineNumber, string.Create(CultureInfo.InvariantCulture, $"is longer than {_maxLineBytes} bytes")));
            }

            var line = reader.Line;
            if (lineNumber == 1 && line.StartsWith(_byteOrderMark))
            {
                line = line[_byteOrderMark.Length..];
            }

            if (line.Length > 0 && line[^1] == (byte)'\r')
            {
                line = line[..^1];
            }

            if (!Utf8.IsValid(line))
            {
                throw new AnchorFileException(LineProblem(lineNumber, "is not valid UTF-8"));
            }

            if (line.IndexOfAnyExcept((byte)' ', (byte)'\t') < 0)
            {
                continue;
            }

            var anchor = Parse(line, lineNumber);
            if (seen.Add((anchor.InstanceId, anchor.Seq, anchor.Hash)))
            {
                anchors.Add(anchor);
            }
        }

        return anchors;
    }

    private static Anchor Parse(ReadOnlySpan<byte> line, long lineNumber)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(line.ToArray());
        }
        catch (JsonException ex)
        {
            throw new AnchorFileException(LineProblem(lineNumber, "is not JSON"), ex);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new AnchorFileException(LineProblem(lineNumber, "is not a JSON object"));
            }

            if (!root.TryGetProperty(AuditFields.InstanceId, out var instance)
                || instance.ValueKind != JsonValueKind.String
                || instance.GetString() is not { Length: > 0 } instanceId)
            {
                throw new AnchorFileException(LineProblem(lineNumber, "has no instance_id string"));
            }

            if (!root.TryGetProperty(AuditFields.Seq, out var seqMember) || !TryReadSeq(seqMember, out var seq))
            {
                throw new AnchorFileException(LineProblem(lineNumber, "has no seq that is a whole number of at least 0"));
            }

            if (!root.TryGetProperty(AuditFields.Hash, out var hashMember)
                || hashMember.ValueKind != JsonValueKind.String
                || hashMember.GetString() is not { Length: _hashLength } hash
                || !IsHex(hash))
            {
                throw new AnchorFileException(LineProblem(lineNumber, "has no hash of 64 hex digits"));
            }

            // The chain's hashes are lowercase (section 7.2); an export may have changed the case.
            return new Anchor(NormalizeInstanceId(instanceId), seq, Convert.ToHexStringLower(Convert.FromHexString(hash)), lineNumber);
        }
    }

    /// <summary>An instance ID as anchors are compared by: in lowercase when it reads as a UUID, and otherwise as it is.</summary>
    public static string NormalizeInstanceId(string instanceId) =>
        Guid.TryParse(instanceId, out _) ? instanceId.ToLowerInvariant() : instanceId;

    // A JSON integer, or a string of decimal digits, as some log exports write every value as a string.
    private static bool TryReadSeq(JsonElement member, out long seq)
    {
        seq = 0;
        switch (member.ValueKind)
        {
            case JsonValueKind.Number:
                return member.TryGetInt64(out seq) && seq >= 0;
            case JsonValueKind.String:
                var text = member.GetString()!;
                return text.Length > 0
                    && text.All(char.IsAsciiDigit)
                    && long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out seq);
            default:
                return false;
        }
    }

    private static bool IsHex(string value) => value.All(char.IsAsciiHexDigit);

    private static string LineProblem(long lineNumber, string problem) =>
        string.Create(CultureInfo.InvariantCulture, $"line {lineNumber} of the anchors file {problem}");
}
