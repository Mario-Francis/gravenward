using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gravenward.Audit.Canonical;

/// <summary>Entry hashes and lines (section 7.3, AUD-3, docs/audit-format.md).</summary>
public static class EntryHash
{
    private const string _hashMember = "hash";

    /// <summary>The <c>prev_hash</c> of the first entry an instance writes (AUD-5).</summary>
    public static string ZeroHash { get; } = new('0', 64);

    /// <summary>
    /// Lowercase hex SHA-256 of the canonical entry without its top-level <c>hash</c> member; <c>prev_hash</c>
    /// stays in. A null entry throws with <see cref="CanonicalJsonError.NullValue"/>, any other non-object with
    /// <see cref="CanonicalJsonError.NotAnObject"/>.
    /// </summary>
    public static string Compute(JsonElement entry)
    {
        if (entry.ValueKind != JsonValueKind.Object)
        {
            throw new CanonicalJsonException(
                entry.ValueKind == JsonValueKind.Null ? CanonicalJsonError.NullValue : CanonicalJsonError.NotAnObject);
        }

        return HexSha256(CanonicalJsonWriter.Write(entry, _hashMember));
    }

    /// <summary>
    /// Checks one audit line, without its LF, against the line form of section 7.3: allowed input, a JSON object,
    /// exactly its own canonical form, and a matching <c>hash</c>, checked in that order. <paramref name="error"/> is
    /// the reason for <see cref="AuditLineStatus.BadJson"/> and <see cref="CanonicalJsonError.None"/> otherwise. A
    /// leading byte order mark is bad JSON; a trailing CR is JSON whitespace, so that line is not canonical.
    /// </summary>
    public static AuditLineStatus CheckLine(ReadOnlySpan<byte> lineWithoutLf, out CanonicalJsonError error)
    {
        var status = CheckLineAndParse(lineWithoutLf, out error, out var entry);
        entry?.Dispose();
        return status;
    }

    /// <summary>
    /// <see cref="CheckLine"/>, which also hands back the parsed entry for every status but
    /// <see cref="AuditLineStatus.BadJson"/>, so that a reader such as the verify tool (VER-2) need not parse the line
    /// again. <paramref name="entry"/> is null for bad JSON; otherwise its root is a JSON object, and the caller
    /// disposes it.
    /// </summary>
    public static AuditLineStatus CheckLineAndParse(
        ReadOnlySpan<byte> lineWithoutLf,
        out CanonicalJsonError error,
        out JsonDocument? entry)
    {
        entry = null;
        if (!CanonicalJson.TryParse(lineWithoutLf, out var document, out error))
        {
            return AuditLineStatus.BadJson;
        }

        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            error = CanonicalJsonError.NotAnObject;
            return AuditLineStatus.BadJson;
        }

        try
        {
            AuditLineStatus status;
            if (!lineWithoutLf.SequenceEqual(CanonicalJsonWriter.Write(root, skipMember: null)))
            {
                status = AuditLineStatus.NotCanonical;
            }
            else if (!root.TryGetProperty(_hashMember, out var written))
            {
                status = AuditLineStatus.MissingHash;
            }
            else
            {
                status = written.ValueKind == JsonValueKind.String
                    && string.Equals(written.GetString(), Compute(root), StringComparison.Ordinal)
                    ? AuditLineStatus.Ok
                    : AuditLineStatus.HashMismatch;
            }

            entry = document;
            return status;
        }
        catch
        {
            document.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The audit line for an entry: its canonical JSON with <c>hash</c> added in its sorted place. The bytes have no
    /// trailing newline; the writer adds it. The entry itself is not changed. A member with no value must be left out:
    /// a null member throws with <see cref="CanonicalJsonError.NullValue"/>.
    /// </summary>
    public static byte[] WriteLine(JsonObject entryWithoutHash, out string entryHash)
    {
        ArgumentNullException.ThrowIfNull(entryWithoutHash);
        if (entryWithoutHash.ContainsKey(_hashMember))
        {
            throw new ArgumentException("The entry already has a hash member.", nameof(entryWithoutHash));
        }

        entryHash = HexSha256(CanonicalJsonWriter.Write(entryWithoutHash));
        var hashMember = new KeyValuePair<string, JsonNode?>(_hashMember, JsonValue.Create(entryHash));
        return CanonicalJsonWriter.Write(entryWithoutHash, hashMember);
    }

    private static string HexSha256(byte[] canonical) => Convert.ToHexStringLower(SHA256.HashData(canonical));
}
