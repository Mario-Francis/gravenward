using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Writing;

// T14: the names AUD-12 gives a partly written line moved aside, which the verify tool looks for.
public sealed class PartialFileNameTests
{
    [Theory]
    [InlineData("audit-000001.jsonl.partial", 1)]
    [InlineData("audit-000001.jsonl.partial.2", 1)]
    [InlineData("audit-000042.jsonl.partial.10", 42)]
    [InlineData("audit-999999.jsonl.partial.123", 999_999)]
    public void PartialNamesAreRead(string name, int number)
    {
        Assert.True(AuditFolder.TryParsePartialFileName(name, out var parsed));
        Assert.Equal(number, parsed);
    }

    [Theory]
    [InlineData("audit-000001.jsonl")]
    [InlineData("audit-000001.jsonl.partial.")]
    [InlineData("audit-000001.jsonl.partial.0")]
    [InlineData("audit-000001.jsonl.partial.1")]
    [InlineData("audit-000001.jsonl.partial.02")]
    [InlineData("audit-000001.jsonl.partial.2x")]
    [InlineData("audit-000001.jsonl.partialx")]
    [InlineData("audit-000001.jsonl.Partial")]
    [InlineData("audit-000000.jsonl.partial")]
    [InlineData("audit-1.jsonl.partial")]
    [InlineData("instance_id")]
    [InlineData("")]
    public void OtherNamesAreNot(string name)
    {
        Assert.False(AuditFolder.TryParsePartialFileName(name, out _));
    }

    // The names MovePartial gives, in turn.
    [Fact]
    public void NamesTheWriterGivesAreRead()
    {
        using var folder = new TestAuditFolder();
        folder.WriteText("audit-000003.jsonl", "{\"a\":1}\n{\"b\"");
        var log = folder.PathOf("audit-000003.jsonl");

        var first = AuditFolder.MovePartial(log, 8, 4, syncFolder: _ => { });
        folder.AppendBytes("audit-000003.jsonl", "{\"c\""u8.ToArray());
        var second = AuditFolder.MovePartial(log, 8, 4, syncFolder: _ => { });

        Assert.Equal("audit-000003.jsonl.partial", first);
        Assert.Equal("audit-000003.jsonl.partial.2", second);
        Assert.True(AuditFolder.TryParsePartialFileName(first, out var number) && number == 3);
        Assert.True(AuditFolder.TryParsePartialFileName(second, out number) && number == 3);
    }
}
