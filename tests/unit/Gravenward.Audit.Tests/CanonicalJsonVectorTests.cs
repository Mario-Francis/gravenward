using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using static Gravenward.Audit.Tests.CanonicalTestHelpers;

namespace Gravenward.Audit.Tests;

// T10: every vector in docs/audit-format.md, read from TestData/vectors.json.
public sealed class CanonicalJsonVectorTests
{
    // Reasons that raw UTF-8 input cannot have, or, for NotAnObject, only a line can have.
    private static readonly CanonicalJsonError[] _notFromRawInput =
    [
        CanonicalJsonError.None,
        CanonicalJsonError.InvalidString,
        CanonicalJsonError.UnsupportedValue,
        CanonicalJsonError.NotAnObject,
    ];

    public static TheoryData<string> AcceptedNames => AuditVectors.AcceptedNames();

    public static TheoryData<string> RefusedNames => AuditVectors.RefusedNames();

    public static TheoryData<string> LineNames => AuditVectors.LineNames();

    [Fact]
    public void TheVectorFileHoldsEveryKindOfVector()
    {
        Assert.True(AuditVectors.Accepted.Count >= 10);
        Assert.True(AuditVectors.Refused.Count >= 10);
        Assert.NotNull(AuditVectors.DecisionEntry.Hash);

        var reasons = AuditVectors.Refused.Select(vector => vector.Reason).ToHashSet();
        Assert.All(
            Enum.GetValues<CanonicalJsonError>().Except(_notFromRawInput),
            reason => Assert.Contains(reason, reasons));
        var statuses = AuditVectors.Lines.Select(vector => vector.Status).ToHashSet();
        Assert.All(Enum.GetValues<AuditLineStatus>(), status => Assert.Contains(status, statuses));
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void CanonicalOutputIsExactlyTheExpectedBytes(string name)
    {
        var vector = AuditVectors.Named(name);

        var canonical = Canonicalize(Utf8(vector.Input));

        Assert.Equal(vector.Canonical, Encoding.UTF8.GetString(canonical));
        Assert.Equal(Utf8(vector.Canonical), canonical);
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void Sha256OfTheCanonicalBytesMatches(string name)
    {
        var vector = AuditVectors.Named(name);

        var canonical = Canonicalize(Utf8(vector.Input));

        Assert.Equal(vector.Sha256, Sha256Hex(canonical));
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void CanonicalFormIsStable(string name)
    {
        var vector = AuditVectors.Named(name);

        var again = Canonicalize(Utf8(vector.Canonical));

        Assert.Equal(Utf8(vector.Canonical), again);
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void ReformattedInputGivesTheSameCanonicalForm(string name)
    {
        var vector = AuditVectors.Named(name);
        using var document = JsonDocument.Parse(vector.Input);

        var reformatted = Reformat(document.RootElement);

        Assert.Equal(Utf8(vector.Canonical), Canonicalize(reformatted));
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void CanonicalStringMatches(string name)
    {
        var vector = AuditVectors.Named(name);
        Assert.True(CanonicalJson.TryParse(Utf8(vector.Input), out var document, out _));
        using (document)
        {
            Assert.Equal(vector.Canonical, CanonicalJson.ToCanonicalString(document.RootElement));
        }
    }

    [Theory]
    [MemberData(nameof(AcceptedNames))]
    public void ParsedNodeGivesTheSameCanonicalForm(string name)
    {
        var vector = AuditVectors.Named(name);

        var node = JsonNode.Parse(vector.Input);

        Assert.Equal(vector.Canonical, Encoding.UTF8.GetString(CanonicalJson.Serialize(node)));
    }

    [Theory]
    [MemberData(nameof(RefusedNames))]
    public void RefusedInputIsRefusedWithItsReason(string name)
    {
        var vector = AuditVectors.RefusedNamed(name);

        var error = ParseError(Convert.FromHexString(vector.InputHex));

        Assert.Equal(vector.Reason, error);
    }

    [Theory]
    [MemberData(nameof(LineNames))]
    public void LineCheckGivesTheExpectedResult(string name)
    {
        var vector = AuditVectors.LineNamed(name);

        var status = EntryHash.CheckLine(Convert.FromHexString(vector.LineHex), out var error);

        Assert.Equal(vector.Status, status);
        Assert.Equal(vector.Reason, error);
    }

    // Section 7.3: a line that was only re-spaced or re-ordered is a changed entry. These pin the choices for CR and
    // a byte order mark in docs/audit-format.md, so that regenerating the vectors cannot change them unnoticed.
    [Theory]
    [InlineData("line_ok", AuditLineStatus.Ok, CanonicalJsonError.None)]
    [InlineData("line_respaced", AuditLineStatus.NotCanonical, CanonicalJsonError.None)]
    [InlineData("line_reordered", AuditLineStatus.NotCanonical, CanonicalJsonError.None)]
    [InlineData("line_trailing_cr", AuditLineStatus.NotCanonical, CanonicalJsonError.None)]
    [InlineData("line_byte_order_mark", AuditLineStatus.BadJson, CanonicalJsonError.ByteOrderMark)]
    [InlineData("line_value_changed", AuditLineStatus.HashMismatch, CanonicalJsonError.None)]
    [InlineData("line_hash_removed", AuditLineStatus.MissingHash, CanonicalJsonError.None)]
    [InlineData("line_null_subject", AuditLineStatus.BadJson, CanonicalJsonError.NullValue)]
    public void LineVectorHasTheDecidedResult(string name, AuditLineStatus status, CanonicalJsonError reason)
    {
        var vector = AuditVectors.LineNamed(name);

        Assert.Equal(status, vector.Status);
        Assert.Equal(reason, vector.Reason);
    }
}
