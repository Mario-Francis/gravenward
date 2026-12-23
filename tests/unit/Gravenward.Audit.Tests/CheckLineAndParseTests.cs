using System.Text.Json;
using Gravenward.Audit.Canonical;

namespace Gravenward.Audit.Tests;

// T14: the line check the verify tool uses, which also hands back the parsed entry, gives the same status and reason
// as EntryHash.CheckLine for every line vector.
public sealed class CheckLineAndParseTests
{
    public static TheoryData<string> LineNames => AuditVectors.LineNames();

    [Theory]
    [MemberData(nameof(LineNames))]
    public void SameResultAsCheckLine(string name)
    {
        var line = Convert.FromHexString(AuditVectors.LineNamed(name).LineHex);
        var expected = EntryHash.CheckLine(line, out var expectedError);

        var status = EntryHash.CheckLineAndParse(line, out var error, out var entry);
        using (entry)
        {
            Assert.Equal(expected, status);
            Assert.Equal(expectedError, error);
            if (status == AuditLineStatus.BadJson)
            {
                Assert.Null(entry);
            }
            else
            {
                Assert.NotNull(entry);
                Assert.Equal(JsonValueKind.Object, entry.RootElement.ValueKind);
            }
        }
    }

    [Fact]
    public void EntryOfAChangedLineCanStillBeRead()
    {
        var line = Convert.FromHexString(AuditVectors.LineNamed("line_value_changed").LineHex);

        var status = EntryHash.CheckLineAndParse(line, out _, out var entry);
        using (entry)
        {
            Assert.Equal(AuditLineStatus.HashMismatch, status);
            Assert.Equal(1042, entry!.RootElement.GetProperty("seq").GetInt64());
        }
    }

    [Fact]
    public void JsonThatIsNotAnObjectHasNoEntry()
    {
        var status = EntryHash.CheckLineAndParse("[1]"u8, out var error, out var entry);

        Assert.Equal(AuditLineStatus.BadJson, status);
        Assert.Equal(CanonicalJsonError.NotAnObject, error);
        Assert.Null(entry);
    }
}
