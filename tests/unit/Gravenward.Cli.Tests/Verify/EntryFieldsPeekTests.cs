using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Cli.Verify;

namespace Gravenward.Cli.Tests.Verify;

// T14: the look ahead reads seq, type and instance_id cheaply, and runs the full line checks only on lines that matter.
public sealed class EntryFieldsPeekTests
{
    private const string _instance = TestChain.InstanceId;

    [Fact]
    public void EntryOfTheInstanceIsRead()
    {
        var chain = new TestChain().Start();
        chain.Add("chain_recovered", new JsonObject { ["reason"] = "fsync_failed", ["caller"] = new JsonObject { ["seq"] = 99, ["type"] = "decision" } });
        var lines = chain.FileNamed("audit-000001.jsonl").Lines;

        Assert.True(EntryFields.TryPeek(Encoding.UTF8.GetBytes(lines[1]), _instance, out var seq, out var recovered));
        Assert.Equal(1, seq);
        Assert.False(recovered);

        // Members of nested objects are not the entry's own.
        Assert.True(EntryFields.TryPeek(Encoding.UTF8.GetBytes(lines[2]), _instance, out seq, out recovered));
        Assert.Equal(2, seq);
        Assert.True(recovered);
    }

    [Theory]
    [InlineData("{\"seq\":1,\"type\":\"decision\",\"instance_id\":\"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d\"}")]
    [InlineData("{\"seq\":1,\"type\":\"decision\"}")]
    [InlineData("{\"type\":\"decision\",\"instance_id\":\"" + _instance + "\"}")]
    [InlineData("{\"seq\":-1,\"instance_id\":\"" + _instance + "\"}")]
    [InlineData("{\"seq\":\"1\",\"instance_id\":\"" + _instance + "\"}")]
    [InlineData("{\"seq\":1,\"instance_id\":\"" + _instance + "\"")]
    [InlineData("[1,2]")]
    [InlineData("not json")]
    [InlineData("")]
    public void LineThatIsNotAnEntryOfTheInstanceIsSkipped(string line)
    {
        Assert.False(EntryFields.TryPeek(Encoding.UTF8.GetBytes(line), _instance, out _, out _));
    }
}
