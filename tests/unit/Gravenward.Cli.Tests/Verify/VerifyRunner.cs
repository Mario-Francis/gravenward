using System.Globalization;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Writing;

namespace Gravenward.Cli.Tests.Verify;

internal static class VerifyRunner
{
    public static CliResult RunVerify(params string[] args) => CliRunner.Run(["verify", .. args]);

    /// <summary>Runs with <c>--json</c>; stdout must be one JSON object, and nothing goes to stderr.</summary>
    public static VerifyJson VerifyAsJson(params string[] args)
    {
        var result = RunVerify([.. args, "--json"]);
        Assert.Empty(result.Stderr);
        using var document = JsonDocument.Parse(result.Stdout);
        return new VerifyJson(result.ExitCode, document.RootElement.Clone(), result.Stdout);
    }

    /// <summary>Writes an anchors file with one line per (instance, seq, hash), as an export would hold them.</summary>
    public static string WriteAnchors(string folder, params (string InstanceId, long Seq, string Hash)[] anchors)
    {
        var path = Path.Combine(folder, "anchors.jsonl");
        var text = new StringBuilder();
        foreach (var (instanceId, seq, hash) in anchors)
        {
            text.Append("{\"instance_id\":\"").Append(instanceId)
                .Append("\",\"seq\":").Append(seq.ToString(CultureInfo.InvariantCulture))
                .Append(",\"hash\":\"").Append(hash)
                .Append("\",\"ts\":\"2026-12-20T12:00:00.000Z\",\"gateway_version\":\"1.2.3-test\"}\n");
        }

        File.WriteAllText(path, text.ToString());
        return path;
    }

    /// <summary>The audit folder of <paramref name="root"/>, apart from the anchors file a test may put beside it.</summary>
    public static string AuditFolderIn(string root)
    {
        var folder = Path.Combine(root, "audit");
        Directory.CreateDirectory(folder);
        return folder;
    }

    public static string LogPath(string folder, int number) => Path.Combine(folder, AuditFolder.LogFileName(number));
}

internal sealed record VerifyJson(int ExitCode, JsonElement Root, string Text)
{
    public string Result => Root.GetProperty("result").GetString()!;

    public JsonElement Problem => Root.GetProperty("problem");

    public JsonElement Checked => Root.GetProperty("checked");

    public JsonElement Anchors => Root.GetProperty("anchors");

    public JsonElement[] Warnings => [.. Root.GetProperty("warnings").EnumerateArray()];

    public bool HasProblem => Root.TryGetProperty("problem", out _);

    /// <summary>Asserts the problem's type, file, line and seq; null means the member is absent.</summary>
    public void AssertProblem(string type, string file, long? line, long? seq)
    {
        Assert.Equal(1, ExitCode);
        Assert.Equal("problem", Result);
        Assert.Equal(type, Problem.GetProperty("type").GetString());
        Assert.Equal(file, Problem.GetProperty("file").GetString());
        AssertOptional(Problem, "line", line);
        AssertOptional(Problem, "seq", seq);
    }

    public static void AssertOptional(JsonElement element, string name, long? expected)
    {
        if (expected is { } value)
        {
            Assert.Equal(value, element.GetProperty(name).GetInt64());
        }
        else
        {
            Assert.False(element.TryGetProperty(name, out _), $"{name} should be absent");
        }
    }

    public int AnchorCount(string category) => Anchors.GetProperty(category).GetInt32();
}
