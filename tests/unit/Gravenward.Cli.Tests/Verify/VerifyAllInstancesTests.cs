using System.Security.Cryptography;
using System.Text.Json;
using Gravenward.Audit.Writing;
using static Gravenward.Cli.Tests.Verify.VerifyRunner;

namespace Gravenward.Cli.Tests.Verify;

// T14: section 7.8 --all-instances. A parent folder with one instance folder per subfolder, each checked as its own
// chain for the instance its instance_id file names, and anchored instances with no folder reported as log_missing.
public sealed class VerifyAllInstancesTests : IDisposable
{
    private const string _first = "audit-000001.jsonl";
    private const string _thirdInstanceId = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
    private const string _helpHint = " (see 'gravenward verify --help')";

    private readonly TempFolder _temp = new();
    private readonly string _parent;

    public VerifyAllInstancesTests()
    {
        _parent = Path.Combine(_temp.Root, "instances");
        Directory.CreateDirectory(_parent);
    }

    public void Dispose()
    {
        _temp.Dispose();
        GC.SuppressFinalize(this);
    }

    // Instance folder "a" holds TestChain.InstanceId's chain (seq 0 to 4), "b" TestChain.OtherInstanceId's (seq 0 to 5).
    private (TestChain A, TestChain B) TwoInstances()
    {
        var a = new TestChain().Start().Decisions(3);
        var b = new TestChain(TestChain.OtherInstanceId).Start().Decisions(4);
        a.WriteTo(InstanceFolder("a"));
        b.WriteTo(InstanceFolder("b"));
        return (a, b);
    }

    private string InstanceFolder(string name)
    {
        var folder = Path.Combine(_parent, name);
        Directory.CreateDirectory(folder);
        return folder;
    }

    private static JsonElement[] Instances(VerifyJson json) => [.. json.Root.GetProperty("instances").EnumerateArray()];

    [Fact]
    public void EachInstanceFolderIsCheckedAsItsOwnChain()
    {
        TwoInstances();

        var result = RunVerify(_parent, "--all-instances");
        var json = VerifyAsJson(_parent, "--all-instances");

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Stderr);
        string[] expected =
        [
            "instance folder a:",
            $"  checked: 1 file, 5 entries, seq 0 to 4, instance {TestChain.InstanceId}",
            "  result: ok",
            "instance folder b:",
            $"  checked: 1 file, 6 entries, seq 0 to 5, instance {TestChain.OtherInstanceId}",
            "  result: ok",
            "checked: 2 instance folders, 0 with a problem",
            "result: ok",
        ];
        Assert.Equal(expected, result.Stdout.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal(0, json.ExitCode);
        Assert.Equal("ok", json.Result);
        Assert.False(json.Root.TryGetProperty("anchors", out _));
        var instances = Instances(json);
        string[] folders = ["a", "b"];
        Assert.Equal(folders, instances.Select(instance => instance.GetProperty("folder").GetString()).ToArray());
        Assert.All(instances, instance => Assert.Equal("ok", instance.GetProperty("result").GetString()));
        Assert.Equal(TestChain.OtherInstanceId, instances[1].GetProperty("checked").GetProperty("instance_id").GetString());
        Assert.Equal(6, instances[1].GetProperty("checked").GetProperty("entries").GetInt64());
        Assert.Equal(2, json.Root.GetProperty("checked").GetProperty("instance_folders").GetInt32());
    }

    // The first problem stops only that instance's check.
    [Fact]
    public void ProblemInOneInstanceFolderExits1AndTheOthersAreStillChecked()
    {
        var a = new TestChain().Start().Decisions(3);
        a.FileNamed(_first).Lines.RemoveAt(2);
        a.WriteTo(InstanceFolder("a"));
        new TestChain(TestChain.OtherInstanceId).Start().Decisions(4).WriteTo(InstanceFolder("b"));

        var json = VerifyAsJson(_parent, "--all-instances");
        var text = RunVerify(_parent, "--all-instances");

        Assert.Equal(1, json.ExitCode);
        Assert.Equal("problem", json.Result);
        var instances = Instances(json);
        Assert.Equal("problem", instances[0].GetProperty("result").GetString());
        var problem = instances[0].GetProperty("problem");
        Assert.Equal("missing_entry", problem.GetProperty("type").GetString());
        Assert.Equal(_first, problem.GetProperty("file").GetString());
        Assert.Equal(3, problem.GetProperty("line").GetInt64());
        Assert.Equal(3, problem.GetProperty("seq").GetInt64());
        Assert.Equal("ok", instances[1].GetProperty("result").GetString());
        Assert.Equal(6, instances[1].GetProperty("checked").GetProperty("entries").GetInt64());
        Assert.Equal(1, json.Root.GetProperty("checked").GetProperty("with_a_problem").GetInt32());
        Assert.Equal(1, text.ExitCode);
        Assert.Contains(
            $"instance folder a:{Environment.NewLine}  problem: missing_entry: {_first} line 3 seq 3: seq 2 is missing (AUD-4){Environment.NewLine}",
            text.Stdout,
            StringComparison.Ordinal);
        Assert.EndsWith(
            $"checked: 2 instance folders, 1 with a problem{Environment.NewLine}result: problem{Environment.NewLine}",
            text.Stdout,
            StringComparison.Ordinal);
    }

    // Each folder is given only its own instance's anchors; an anchored instance with no folder is a log missing.
    [Fact]
    public void AnchoredInstanceWithNoFolderIsALogMissing()
    {
        var (a, b) = TwoInstances();
        var anchors = WriteAnchors(
            _temp.Root,
            (TestChain.InstanceId, 3, a.Entries[3].Hash),
            (TestChain.OtherInstanceId, 5, b.Entries[5].Hash),
            (_thirdInstanceId, 7, b.Entries[5].Hash),
            (_thirdInstanceId, 9, b.Entries[5].Hash));

        var json = VerifyAsJson(_parent, "--all-instances", "--anchors", anchors);
        var text = RunVerify(_parent, "--all-instances", "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        Assert.Equal("problem", json.Result);
        var instances = Instances(json);
        Assert.All(instances, instance =>
        {
            Assert.Equal("ok", instance.GetProperty("result").GetString());
            Assert.Equal(1, instance.GetProperty("anchors").GetProperty("matched").GetInt32());
            Assert.Equal(0, instance.GetProperty("anchors").GetProperty("other_instance").GetInt32());
            Assert.True(instance.GetProperty("anchors").GetProperty("all_instances").GetBoolean());
        });
        var anchorsJson = json.Root.GetProperty("anchors");
        Assert.Equal(1, anchorsJson.GetProperty("log_missing").GetInt32());
        var problem = Assert.Single(anchorsJson.GetProperty("problems").EnumerateArray());
        Assert.Equal("log_missing", problem.GetProperty("type").GetString());
        Assert.Equal(_thirdInstanceId, problem.GetProperty("instance_id").GetString());
        Assert.Equal(2, problem.GetProperty("anchors").GetInt32());
        Assert.Equal(3, problem.GetProperty("line").GetInt64());
        Assert.Equal(1, text.ExitCode);
        Assert.Contains(
            $"anchor problem: log_missing: anchors line 3: instance {_thirdInstanceId} has 2 anchors and no instance folder here{Environment.NewLine}",
            text.Stdout,
            StringComparison.Ordinal);
        Assert.Contains($"checked: 2 instance folders, 0 with a problem, 1 log_missing{Environment.NewLine}", text.Stdout, StringComparison.Ordinal);
    }

    // The instance_id file, not the folder's name, names its instance.
    [Fact]
    public void InstanceFoldersAreMatchedByTheirInstanceIdFile()
    {
        var chain = new TestChain().Start().Decisions(3);
        chain.WriteTo(InstanceFolder(TestChain.OtherInstanceId));
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId, 4, chain.Entries[4].Hash));

        var json = VerifyAsJson(_parent, "--all-instances", "--anchors", anchors);

        Assert.Equal(0, json.ExitCode);
        var instance = Assert.Single(Instances(json));
        Assert.Equal(TestChain.OtherInstanceId, instance.GetProperty("folder").GetString());
        Assert.Equal(TestChain.InstanceId, instance.GetProperty("checked").GetProperty("instance_id").GetString());
        Assert.Equal(1, instance.GetProperty("anchors").GetProperty("matched").GetInt32());
        Assert.Equal(0, json.Root.GetProperty("anchors").GetProperty("log_missing").GetInt32());
    }

    [Fact]
    public void SubfolderWithNeitherAnInstanceIdNorLogFilesIsPassedOver()
    {
        TwoInstances();
        InstanceFolder("empty");
        File.WriteAllText(Path.Combine(InstanceFolder("notes"), "readme.txt"), "not an audit folder\n");

        var json = VerifyAsJson(_parent, "--all-instances");

        Assert.Equal(0, json.ExitCode);
        string[] folders = ["a", "b"];
        Assert.Equal(folders, Instances(json).Select(instance => instance.GetProperty("folder").GetString()).ToArray());
    }

    // Section 7.8: the instance_id file is missing; the instance its entries name keeps its anchors from being a log
    // missing, and they are not checked.
    [Fact]
    public void SubfolderWithLogFilesButNoInstanceIdIsAProblem()
    {
        TwoInstances();
        var third = new TestChain(_thirdInstanceId).Start().Decisions(2);
        third.WriteTo(InstanceFolder("c"), withInstanceId: false);
        var anchors = WriteAnchors(_temp.Root, (_thirdInstanceId, 2, third.Entries[2].Hash));

        var json = VerifyAsJson(_parent, "--all-instances", "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        var instance = Instances(json)[2];
        Assert.Equal("c", instance.GetProperty("folder").GetString());
        var problem = instance.GetProperty("problem");
        Assert.Equal("break_between_files", problem.GetProperty("type").GetString());
        Assert.Equal(AuditFolder.InstanceIdFileName, problem.GetProperty("file").GetString());
        Assert.False(problem.TryGetProperty("line", out _));
        Assert.False(problem.TryGetProperty("seq", out _));
        Assert.Equal(0, instance.GetProperty("checked").GetProperty("entries").GetInt64());
        Assert.Equal(1, instance.GetProperty("anchors").GetProperty("not_checked").GetInt32());
        Assert.Equal(0, json.Root.GetProperty("anchors").GetProperty("log_missing").GetInt32());
    }

    // An instance folder whose log files are gone, leaving instance_id, is an empty chain; its anchors show the loss.
    [Fact]
    public void InstanceFolderWithOnlyItsInstanceIdHasItsAnchorsMissingFromChain()
    {
        var (a, _) = TwoInstances();
        File.Delete(Path.Combine(_parent, "a", _first));
        var anchors = WriteAnchors(_temp.Root, (TestChain.InstanceId, 3, a.Entries[3].Hash));

        var json = VerifyAsJson(_parent, "--all-instances", "--anchors", anchors);

        Assert.Equal(1, json.ExitCode);
        var instance = Instances(json)[0];
        Assert.Equal("no log files yet", instance.GetProperty("note").GetString());
        Assert.Equal(1, instance.GetProperty("anchors").GetProperty("missing_from_chain").GetInt32());
    }

    [Fact]
    public void ParentFolderThatHoldsLogFilesIsAUsageError()
    {
        new TestChain().Start().WriteTo(_parent);

        var result = RunVerify(_parent, "--all-instances");

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal(
            $"gravenward: {_parent} holds audit log files itself; with --all-instances, give the folder that holds one audit folder per instance{_helpHint}{Environment.NewLine}",
            result.Stderr);
    }

    // Section 7.8 (Draft 21): one chain per instance, so a copied instance folder is refused before any chain is checked.
    [Fact]
    public void TwoSubfoldersWithTheSameInstanceIdAreAUsageError()
    {
        TwoInstances();
        new TestChain().Start().Decisions(1).WriteTo(InstanceFolder("c"));
        var expected =
            $"the instance folders a and c have the same instance_id {TestChain.InstanceId}; with --all-instances, each instance must have one folder";

        var text = RunVerify(_parent, "--all-instances");
        var json = RunVerify(_parent, "--all-instances", "--json");

        Assert.Equal(2, text.ExitCode);
        Assert.Empty(text.Stdout);
        Assert.Equal($"gravenward: {expected}{_helpHint}{Environment.NewLine}", text.Stderr);
        Assert.Equal(2, json.ExitCode);
        using var document = JsonDocument.Parse(json.Stdout);
        Assert.Equal("error", document.RootElement.GetProperty("result").GetString());
        Assert.Equal(expected, document.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public void FileWithAllInstancesIsAUsageError()
    {
        var (a, _) = TwoInstances();
        var file = Path.Combine(_parent, "a", a.Files[0].Name);

        var result = RunVerify(file, "--all-instances", "--json");

        Assert.Equal(2, result.ExitCode);
        Assert.Equal(
            $"gravenward: --all-instances needs a folder that holds one audit folder per instance, not a file{_helpHint}{Environment.NewLine}",
            result.Stderr);
        using var document = JsonDocument.Parse(result.Stdout);
        Assert.Equal("error", document.RootElement.GetProperty("result").GetString());
    }

    [Fact]
    public void ParentWithNoInstanceFolderExits2()
    {
        InstanceFolder("empty");

        var result = RunVerify(_parent, "--all-instances");

        Assert.Equal(2, result.ExitCode);
        Assert.Equal(
            $"gravenward: {_parent} holds no instance folder: none of its folders has an instance_id file or audit log files{Environment.NewLine}",
            result.Stderr);
    }

    // VER-5: nothing in the parent or its instance folders is written.
    [Fact]
    public void AllInstancesLeavesFilesUnchanged()
    {
        TwoInstances();
        File.AppendAllText(Path.Combine(_parent, "b", _first), "{\"partly");
        var before = Snapshot();

        Assert.Equal(0, RunVerify(_parent, "--all-instances").ExitCode);

        Assert.Equal(before, Snapshot());
    }

    private string Snapshot() => string.Join(
        "\n",
        Directory.EnumerateFileSystemEntries(_temp.Root, "*", SearchOption.AllDirectories)
            .Order(StringComparer.Ordinal)
            .Select(path => File.Exists(path)
                ? $"{path} {Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))}"
                : path));
}
