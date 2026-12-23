using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using static Gravenward.Audit.Tests.CanonicalTestHelpers;

namespace Gravenward.Audit.Tests;

// T10: entry hashes per section 7.3 and AUD-3, and the line format in docs/audit-format.md.
public sealed class EntryHashTests
{
    private const string _hashMember = "hash";
    private const string _prevHashMember = "prev_hash";

    [Fact]
    public void DecisionEntryVectorHasTheExpectedHash()
    {
        var vector = AuditVectors.DecisionEntry;
        using var document = JsonDocument.Parse(vector.Input);

        var computed = EntryHash.Compute(document.RootElement);

        Assert.Equal(vector.Hash, computed);
        Assert.Equal(vector.Hash, document.RootElement.GetProperty(_hashMember).GetString());
    }

    [Fact]
    public void HashIsSha256OfTheCanonicalEntryWithoutHash()
    {
        var entry = DecisionEntryNode();
        entry.Remove(_hashMember);

        var expected = Sha256Hex(CanonicalJson.Serialize(entry));

        Assert.Equal(expected, EntryHash.Compute(ToElement(entry)));
        Assert.Equal(AuditVectors.DecisionEntry.Hash, expected);
    }

    [Fact]
    public void HashMemberIsLeftOut()
    {
        var withOtherHash = DecisionEntryNode();
        withOtherHash[_hashMember] = EntryHash.ZeroHash;
        var withoutHash = DecisionEntryNode();
        withoutHash.Remove(_hashMember);

        Assert.Equal(AuditVectors.DecisionEntry.Hash, EntryHash.Compute(ToElement(withOtherHash)));
        Assert.Equal(AuditVectors.DecisionEntry.Hash, EntryHash.Compute(ToElement(withoutHash)));
    }

    [Fact]
    public void OnlyTheTopLevelHashIsLeftOut()
    {
        var entry = DecisionEntryNode();
        var original = EntryHash.Compute(ToElement(entry));
        entry["caller"]![_hashMember] = "nested";

        Assert.NotEqual(original, EntryHash.Compute(ToElement(entry)));
    }

    [Fact]
    public void PrevHashIsIncluded()
    {
        var changed = DecisionEntryNode();
        changed[_prevHashMember] = EntryHash.ZeroHash;
        var removed = DecisionEntryNode();
        removed.Remove(_prevHashMember);

        Assert.NotEqual(AuditVectors.DecisionEntry.Hash, EntryHash.Compute(ToElement(changed)));
        Assert.NotEqual(AuditVectors.DecisionEntry.Hash, EntryHash.Compute(ToElement(removed)));
    }

    [Fact]
    public void ChangingAnyFieldChangesTheHash()
    {
        var names = FieldNames();
        Assert.True(names.Count >= 10);

        var hashes = new HashSet<string>(StringComparer.Ordinal) { AuditVectors.DecisionEntry.Hash! };
        foreach (var name in names)
        {
            var entry = DecisionEntryNode();
            entry[name] = Changed(entry[name]);

            Assert.True(hashes.Add(EntryHash.Compute(ToElement(entry))), $"changing {name} did not change the hash");
        }

        var nested = DecisionEntryNode();
        nested["caller"]!["sub"] = "test-subject-0003";
        Assert.True(hashes.Add(EntryHash.Compute(ToElement(nested))));

        var role = DecisionEntryNode();
        role["caller"]!["roles"]!.AsArray().Add(JsonValue.Create("ContractorPortal"));
        Assert.True(hashes.Add(EntryHash.Compute(ToElement(role))));
    }

    [Fact]
    public void ZeroHashIsSixtyFourZeros()
    {
        Assert.Equal(64, EntryHash.ZeroHash.Length);
        Assert.Matches("^0{64}$", EntryHash.ZeroHash);
    }

    [Fact]
    public void WriteLineGivesTheVectorLine()
    {
        var vector = AuditVectors.DecisionEntry;
        var entry = DecisionEntryNode();
        entry.Remove(_hashMember);
        var before = entry.ToJsonString();

        var line = EntryHash.WriteLine(entry, out var entryHash);

        Assert.Equal(vector.Hash, entryHash);
        Assert.Equal(vector.Canonical, Encoding.UTF8.GetString(line));
        Assert.Equal(before, entry.ToJsonString());
    }

    [Fact]
    public void WriteLineIsCanonicalWithTheHashInItsSortedPlace()
    {
        var entry = DecisionEntryNode();
        entry.Remove(_hashMember);

        var line = EntryHash.WriteLine(entry, out var entryHash);

        Assert.DoesNotContain((byte)'\n', line);
        Assert.Equal(line, Canonicalize(line));
        var text = Encoding.UTF8.GetString(line);
        var hashInPlace = $"\"decision\":\"deny\",\"hash\":\"{entryHash}\",\"instance_id\":";
        Assert.Contains(hashInPlace, text, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(line);
        Assert.Equal(entryHash, EntryHash.Compute(document.RootElement));
        Assert.Equal(entryHash, document.RootElement.GetProperty(_hashMember).GetString());
    }

    [Fact]
    public void WriteLinePutsHashAmongTheOtherMembers()
    {
        var entry = new JsonObject { ["v"] = 1, ["prev_hash"] = EntryHash.ZeroHash, ["aaa"] = "x" };
        var zeros = EntryHash.ZeroHash;

        var line = Encoding.UTF8.GetString(EntryHash.WriteLine(entry, out var entryHash));

        Assert.Equal($"{{\"aaa\":\"x\",\"hash\":\"{entryHash}\",\"prev_hash\":\"{zeros}\",\"v\":1}}", line);
        Assert.Equal(Sha256Hex(Utf8($"{{\"aaa\":\"x\",\"prev_hash\":\"{zeros}\",\"v\":1}}")), entryHash);
    }

    [Fact]
    public void WriteLineRefusesAnEntryThatHasAHash()
    {
        var entry = DecisionEntryNode();

        Assert.Throws<ArgumentException>(() => EntryHash.WriteLine(entry, out _));
    }

    [Fact]
    public void WriteLineRefusesAFloatingPointValue()
    {
        var entry = new JsonObject { ["v"] = 1, ["duration_ms"] = 1.5 };

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.WriteLine(entry, out _));

        Assert.Equal(CanonicalJsonError.UnsupportedValue, exception.Error);
    }

    [Fact]
    public void WriteLineRefusesANullMember()
    {
        var entry = new JsonObject
        {
            ["v"] = 1,
            ["caller"] = new JsonObject { ["issuer"] = "entra", ["sub"] = null },
        };

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.WriteLine(entry, out _));

        Assert.Equal(CanonicalJsonError.NullValue, exception.Error);
    }

    [Fact]
    public void NullEntryIsRefused()
    {
        using var document = JsonDocument.Parse("null");

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.Compute(document.RootElement));

        Assert.Equal(CanonicalJsonError.NullValue, exception.Error);
    }

    [Fact]
    public void EntryWithANullMemberIsRefused()
    {
        using var document = JsonDocument.Parse("{\"v\":1,\"caller\":{\"issuer\":\"entra\",\"sub\":null}}");

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.Compute(document.RootElement));

        Assert.Equal(CanonicalJsonError.NullValue, exception.Error);
    }

    [Fact]
    public void WriteLineOutputPassesTheLineCheck()
    {
        var entry = DecisionEntryNode();
        entry.Remove(_hashMember);

        var line = EntryHash.WriteLine(entry, out _);

        Assert.Equal(AuditLineStatus.Ok, EntryHash.CheckLine(line, out var error));
        Assert.Equal(CanonicalJsonError.None, error);
    }

    [Fact]
    public void ChangingAnyFieldOfALineIsAHashMismatch()
    {
        foreach (var name in FieldNames())
        {
            var entry = DecisionEntryNode();
            entry[name] = Changed(entry[name]);

            var status = EntryHash.CheckLine(CanonicalJson.Serialize(entry), out var error);

            Assert.Equal(AuditLineStatus.HashMismatch, status);
            Assert.Equal(CanonicalJsonError.None, error);
        }
    }

    [Fact]
    public void LineCheckTakesTheLineWithoutItsLf()
    {
        var line = Utf8(AuditVectors.DecisionEntry.Canonical + "\n");

        Assert.Equal(AuditLineStatus.NotCanonical, EntryHash.CheckLine(line, out _));
    }

    [Theory]
    [InlineData("{\"hash\":1,\"v\":1}")]
    [InlineData("{\"hash\":true,\"v\":1}")]
    [InlineData("{\"hash\":[],\"v\":1}")]
    [InlineData("{\"hash\":\"\",\"v\":1}")]
    public void HashThatIsNotTheComputedStringIsAMismatch(string line)
    {
        Assert.Equal(AuditLineStatus.HashMismatch, EntryHash.CheckLine(Utf8(line), out _));
    }

    [Fact]
    public void LineWithAnEmptyObjectHasNoHash()
    {
        Assert.Equal(AuditLineStatus.MissingHash, EntryHash.CheckLine("{}"u8, out _));
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("\"hash\"")]
    [InlineData("1")]
    public void EntryThatIsNotAnObjectIsRefused(string json)
    {
        using var document = JsonDocument.Parse(json);

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.Compute(document.RootElement));

        Assert.Equal(CanonicalJsonError.NotAnObject, exception.Error);
    }

    [Fact]
    public void TwoHashMembersAreRefused()
    {
        // JsonDocument.Parse allows duplicate member names by default; the hash must still not pick one.
        using var document = JsonDocument.Parse("{\"hash\":\"a\",\"hash\":\"b\",\"v\":1}");

        var exception = Assert.Throws<CanonicalJsonException>(() => EntryHash.Compute(document.RootElement));

        Assert.Equal(CanonicalJsonError.DuplicateMemberName, exception.Error);
    }

    private static JsonObject DecisionEntryNode() => JsonNode.Parse(AuditVectors.DecisionEntry.Input)!.AsObject();

    private static List<string> FieldNames() =>
        DecisionEntryNode().Select(member => member.Key).Where(name => name != _hashMember).ToList();

    private static JsonNode? Changed(JsonNode? value) =>
        value is JsonValue number && number.GetValueKind() == JsonValueKind.Number
            ? JsonValue.Create(number.GetValue<long>() + 1)
            : JsonValue.Create("changed");

    private static JsonElement ToElement(JsonNode node) => JsonSerializer.SerializeToElement(node);
}
