using System.Text.Json;
using System.Text.RegularExpressions;

namespace Gravenward.Core.Tests.Controls;

// T22, DEP-5 and DEP-6: controls/controls.json's controls are exactly DEP-5's list, in its order, with DEP-5's names
// and statuses; every requirement ID it cites is a row of docs/requirements.md, and so is every requirement DEP-5 names
// for a control; every file, heading and CI step named in its evidence exists, and every test file it names holds
// tests; and its statement, which controls/README.md repeats, says what DEP-6 asks. CI's step "Control mapping matches
// its schema" validates the file against schema/controls.schema.json (scripts/check-controls-schema.py, with Python
// jsonschema); here the schema is only checked to be 2020-12 with an $id and no open object.
public sealed partial class ControlsMappingTests
{
    private static readonly string _controlsPath = TestData("controls.json");
    private static readonly string _schemaPath = TestData("controls.schema.json");
    private static readonly string _requirementsPath = TestData("requirements.md");
    private static readonly string _readmePath = TestData("controls-README.md");

    // Evidence that is a command must be one of the CLI's (build plan section 2).
    private static readonly string[] _commands = ["gravenward verify ", "gravenward policy test "];

    [Fact]
    public void SchemaDeclaresDraft202012AndAnId()
    {
        using var schema = Load(_schemaPath);

        var root = schema.RootElement;
        Assert.Equal("https://json-schema.org/draft/2020-12/schema", root.GetProperty("$schema").GetString());
        Assert.EndsWith("/schema/controls.schema.json", root.GetProperty("$id").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void EveryObjectSchemaDisallowsAdditionalProperties()
    {
        using var schema = Load(_schemaPath);

        var open = new List<string>();
        CollectOpenObjectSchemas(schema.RootElement, "#", open);

        Assert.Empty(open);
    }

    [Fact]
    public void EveryRequirementIdIsARowOfTheRequirements()
    {
        var rows = RequirementRows();
        using var controls = Load(_controlsPath);

        var unknown = Controls(controls)
            .SelectMany(control => Strings(control, "requirements").Select(id => (Control: Id(control), Id: id)))
            .Where(cited => !rows.ContainsKey(cited.Id))
            .Select(cited => cited.Control + " cites " + cited.Id);

        Assert.Empty(unknown);
    }

    [Fact]
    public void ControlsAreExactlyDep5sListInOrder()
    {
        var expected = Dep5List().Select(item => (item.Id, item.Name, item.Status)).ToList();
        using var controls = Load(_controlsPath);

        var actual = Controls(controls)
            .Select(control => (Id(control), Text(control, "name"), Text(control, "status")))
            .ToList();

        Assert.Equal(16, expected.Count);
        Assert.Equal(expected, actual);
    }

    // DEP-5 names AUD-9 for AU-5, and POL-6 and POL-7 for SI-10.
    [Fact]
    public void EveryRequirementDep5NamesForAControlIsCitedByIt()
    {
        using var controls = Load(_controlsPath);
        var cited = Controls(controls)
            .ToDictionary(Id, control => Strings(control, "requirements"), StringComparer.Ordinal);

        var named = Dep5List()
            .SelectMany(item => RequirementId().Matches(item.Detail).Select(match => (item.Id, match.Value)))
            .ToList();
        var missing = named
            .Where(pair => !cited[pair.Id].Contains(pair.Value))
            .Select(pair => pair.Id + " does not cite " + pair.Value);

        Assert.Contains(("AU-5", "AUD-9"), named);
        Assert.Contains(("SI-10", "POL-6"), named);
        Assert.Contains(("SI-10", "POL-7"), named);
        Assert.Empty(missing);
    }

    [Fact]
    public void StatementSaysTheMappingHelpsAnAssessmentAndDoesNotMakeASystemCompliant()
    {
        using var controls = Load(_controlsPath);
        var statement = Text(controls.RootElement, "statement");

        Assert.Contains("help an institution with its own assessment", statement, StringComparison.Ordinal);
        Assert.Contains("does not by itself make a system compliant", statement, StringComparison.Ordinal);
    }

    [Fact]
    public void ReadmeRepeatsTheStatement()
    {
        using var controls = Load(_controlsPath);
        var statement = Text(controls.RootElement, "statement");

        Assert.True(File.Exists(_readmePath), $"Missing {_readmePath}");
        Assert.Contains(statement, File.ReadAllText(_readmePath), StringComparison.Ordinal);
    }

    // A path is any word with a '/' that is not absolute, a placeholder or an option, as in
    // "gravenward policy test --policy samples/policies/example.yaml --path /PermitService.asmx", where only the policy
    // is a file. A '#' after a Markdown file names one of its headings, as GitHub links it, and after a test file (a
    // .cs file under tests/) one of its tests, checked below. A CI step is written as '.github/workflows/ci.yml (step
    // "<name>")' and must be a step of that name.
    [Fact]
    public void EveryFileHeadingAndStepNamedInEvidenceExists()
    {
        var root = RepositoryRoot();
        using var controls = Load(_controlsPath);

        var named = EvidencePaths(controls);
        var problems = new List<string>();
        foreach (var (label, relative, fragment, step) in named)
        {
            var path = Path.Combine(root, relative);
            if (!File.Exists(path) && !Directory.Exists(path))
            {
                problems.Add(label + ": no " + relative);
            }
            else if (fragment is not null && !IsTestFile(relative) && !HeadingSlugs(path).Contains(fragment))
            {
                problems.Add(label + ": " + relative + " has no heading " + fragment);
            }
            else if (step is not null && !HasStep(path, step))
            {
                problems.Add(label + ": " + relative + " has no step named " + step);
            }
        }

        Assert.True(named.Count > 0, "no evidence names a file");
        Assert.Empty(problems);
    }

    // Every test file named in evidence defines a public class of the file's name with at least one [Fact] or [Theory]
    // method, and a test file with '#<method>' names the test <class>.<method>, which must be one of those methods.
    [Fact]
    public void EveryTestNamedInEvidenceIsATest()
    {
        var root = RepositoryRoot();
        using var controls = Load(_controlsPath);

        var named = EvidencePaths(controls).Where(item => IsTestFile(item.Relative)).ToList();
        var problems = new List<string>();
        foreach (var (label, relative, method, _) in named)
        {
            var path = Path.Combine(root, relative);
            var className = Path.GetFileNameWithoutExtension(relative);
            var tests = File.Exists(path) ? TestMethods(File.ReadAllLines(path), className) : null;
            if (tests is null)
            {
                problems.Add(label + ": " + relative + " defines no public class " + className);
            }
            else if (tests.Count == 0)
            {
                problems.Add(label + ": " + className + " has no [Fact] or [Theory] method");
            }
            else if (method is not null && !tests.Contains(method))
            {
                problems.Add(label + ": " + className + "." + method + " is not a [Fact] or [Theory] method");
            }
        }

        Assert.True(named.Count > 0, "no evidence names a test file");
        Assert.Empty(problems);
    }

    // The reader behind the check above, on a file with the class it looks for, a class before it and one after it.
    [Fact]
    public void TestMethodsFindsOnlyTheTestsOfTheNamedClass()
    {
        var lines = """
            namespace Sample;

            public sealed class BeforeTests
            {
                [Fact]
                public void InTheClassBefore()
                {
                }
            }

            public sealed partial class SampleTests(SampleFixture fixture) : IClassFixture<SampleFixture>
            {
                // A comment.
                [Fact]
                public void PlainFact()
                {
                    Assert.NotNull(fixture);
                }

                [Theory]
                // A comment between attributes.
                [InlineData(1)]
                [Trait("kind", "sample")]
                public async Task TheoryWithData(int value)
                {
                    await Task.Yield();
                }

                [Fact(Skip = "still a test")]
                public static void SkippedFact()
                {
                }

                [Trait("kind", "Fact")]
                public void TraitOnly()
                {
                }

                public void NoAttribute()
                {
                }

                [Fact]
                private void NotPublic()
                {
                }

                private sealed class Nested
                {
                    [Fact]
                    public void InANestedClass()
                    {
                    }
                }
            }

            public sealed class AfterTests
            {
                [Fact]
                public void InTheClassAfter()
                {
                }
            }
            """.ReplaceLineEndings("\n").Split('\n');

        Assert.Equal("PlainFact, TheoryWithData, SkippedFact", Joined(TestMethods(lines, "SampleTests")));
        Assert.Equal("InTheClassBefore", Joined(TestMethods(lines, "BeforeTests")));
        Assert.Equal("InTheClassAfter", Joined(TestMethods(lines, "AfterTests")));
        Assert.Equal("no class", Joined(TestMethods(lines, "Nested")));
        Assert.Equal("no class", Joined(TestMethods(lines, "MissingTests")));

        static string Joined(List<string>? tests) => tests is null ? "no class" : string.Join(", ", tests);
    }

    [Fact]
    public void EvidenceCommandsAreGravenwardCommands()
    {
        using var controls = Load(_controlsPath);

        var unknown = Controls(controls)
            .SelectMany(control => Strings(control, "evidence").Select(text => (Control: Id(control), Evidence: text)))
            .Where(item => item.Evidence.StartsWith("gravenward", StringComparison.Ordinal))
            .Where(item => !_commands.Any(command => item.Evidence.StartsWith(command, StringComparison.Ordinal)))
            .Select(item => item.Control + ": " + item.Evidence);

        Assert.Empty(unknown);
    }

    private static bool HasStep(string workflowPath, string name) =>
        File.ReadLines(workflowPath).Any(line => line.Trim() == "- name: " + name);

    private static string TestData(string name) => Path.Combine(AppContext.BaseDirectory, "TestData", name);

    private static JsonDocument Load(string path)
    {
        Assert.True(File.Exists(path), $"Missing {path}");
        return JsonDocument.Parse(File.ReadAllText(path));
    }

    private static JsonElement.ArrayEnumerator Controls(JsonDocument controls) =>
        controls.RootElement.GetProperty("controls").EnumerateArray();

    private static string Id(JsonElement control) => Text(control, "id");

    private static string Text(JsonElement element, string name) =>
        element.GetProperty(name).GetString() ?? string.Empty;

    private static List<string> Strings(JsonElement element, string name) =>
        element.GetProperty(name).EnumerateArray().Select(item => item.GetString() ?? string.Empty).ToList();

    // Every table row of docs/requirements.md whose first cell is a requirement ID, such as AUD-9 or DEP-5, with the
    // whole line. Cells may hold '|' themselves (POL-10's --expect allow|deny), so only the first cell is split off.
    private static Dictionary<string, string> RequirementRows()
    {
        var rows = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in File.ReadLines(_requirementsPath))
        {
            var match = RequirementRow().Match(line);
            if (match.Success)
            {
                Assert.True(rows.TryAdd(match.Groups["id"].Value, line), match.Groups["id"].Value + " has two rows");
            }
        }

        Assert.NotEmpty(rows);
        return rows;
    }

    // The list in DEP-5's row: "List: AC-3 Access Enforcement (supports); ...; SI-10 Information Input Validation
    // (partial, POL-6 and POL-7)." Detail is the text in the parentheses after the status, such as ", AUD-9".
    private static List<Dep5Control> Dep5List()
    {
        var row = RequirementRows()["DEP-5"];
        const string start = "List: ";
        var from = row.IndexOf(start, StringComparison.Ordinal);
        Assert.True(from >= 0, "DEP-5 has no list");
        var list = row[(from + start.Length)..];
        list = list[..list.IndexOf(" |", StringComparison.Ordinal)];

        var matches = Dep5Entry().Matches(list);

        // Nothing in the list is skipped: the matches, joined with "; ", give the list back.
        Assert.Equal(list.TrimEnd('.'), string.Join("; ", matches.Select(match => match.Value)));
        return matches
            .Select(match => new Dep5Control(
                match.Groups["id"].Value,
                match.Groups["name"].Value,
                match.Groups["status"].Value,
                match.Groups["detail"].Value))
            .ToList();
    }

    private static bool IsRepositoryPath(string word) =>
        word.Contains('/', StringComparison.Ordinal)
        && !word.StartsWith('/')
        && !word.StartsWith('<')
        && !word.StartsWith('-')
        && !word.Contains("://", StringComparison.Ordinal);

    // Every path named in the evidence, with the text after a '#' and the name of a CI step.
    private static List<EvidencePath> EvidencePaths(JsonDocument controls)
    {
        var paths = new List<EvidencePath>();
        foreach (var control in Controls(controls))
        {
            foreach (var evidence in Strings(control, "evidence"))
            {
                var step = CiStep().Match(evidence);
                string[] words = step.Success ? [step.Groups["file"].Value] : evidence.Split(' ');
                foreach (var word in words.Where(IsRepositoryPath))
                {
                    var hash = word.IndexOf('#', StringComparison.Ordinal);
                    paths.Add(new EvidencePath(
                        Id(control) + ": " + evidence,
                        hash < 0 ? word : word[..hash],
                        hash < 0 ? null : word[(hash + 1)..],
                        step.Success ? step.Groups["name"].Value : null));
                }
            }
        }

        return paths;
    }

    private static bool IsTestFile(string relative) =>
        relative.StartsWith("tests/", StringComparison.Ordinal) && relative.EndsWith(".cs", StringComparison.Ordinal);

    // The [Fact] and [Theory] methods of a top-level public class, or null when there is no such class. The test files
    // use file-scoped namespaces, so a top-level class starts at the start of a line and ends at the first line that is
    // only "}", and its members are indented four spaces; deeper lines (method bodies, nested classes) and comments
    // are skipped. A public method is a test when one of the attribute lines right above it starts with [Fact or
    // [Theory.
    private static List<string>? TestMethods(string[] lines, string className)
    {
        var start = -1;
        for (var i = 0; i < lines.Length && start < 0; i++)
        {
            var declaration = TopLevelClass().Match(lines[i]);
            if (declaration.Success && declaration.Groups["name"].Value == className)
            {
                start = i;
            }
        }

        if (start < 0)
        {
            return null;
        }

        var tests = new List<string>();
        var isTest = false;
        for (var i = start + 1; i < lines.Length && lines[i] != "}"; i++)
        {
            var line = lines[i];
            if (!MemberLine().IsMatch(line) || line.StartsWith("    //", StringComparison.Ordinal))
            {
                continue;
            }

            if (line.StartsWith("    [", StringComparison.Ordinal))
            {
                isTest |= TestAttribute().IsMatch(line);
                continue;
            }

            var method = PublicMethod().Match(line);
            if (isTest && method.Success)
            {
                tests.Add(method.Groups["name"].Value);
            }

            isTest = false;
        }

        return tests;
    }

    // GitHub's heading anchors: lower case, only letters, digits, spaces, '-' and '_' kept, spaces made '-'. Headings
    // inside fenced code blocks are not headings.
    private static HashSet<string> HeadingSlugs(string markdownPath)
    {
        var slugs = new HashSet<string>(StringComparer.Ordinal);
        var inFence = false;
        foreach (var line in File.ReadLines(markdownPath))
        {
            if (line.StartsWith("```", StringComparison.Ordinal))
            {
                inFence = !inFence;
                continue;
            }

            var heading = Heading().Match(line);
            if (!inFence && heading.Success)
            {
                var text = heading.Groups["text"].Value.Trim().ToLowerInvariant();
                var kept = text.Where(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '_').ToArray();
                slugs.Add(new string(kept).Replace(' ', '-'));
            }
        }

        return slugs;
    }

    // The folder that holds Gravenward.slnx, above the test's output folder.
    private static string RepositoryRoot()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            if (File.Exists(Path.Combine(folder.FullName, "Gravenward.slnx")))
            {
                return folder.FullName;
            }
        }

        Assert.Fail($"No folder above {AppContext.BaseDirectory} holds Gravenward.slnx");
        return string.Empty;
    }

    private static void CollectOpenObjectSchemas(JsonElement element, string location, List<string> open)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            if (element.TryGetProperty("type", out var type)
                && type.ValueKind == JsonValueKind.String
                && type.GetString() == "object"
                && !(element.TryGetProperty("additionalProperties", out var additional)
                    && additional.ValueKind == JsonValueKind.False))
            {
                open.Add(location);
            }

            foreach (var property in element.EnumerateObject())
            {
                CollectOpenObjectSchemas(property.Value, location + "/" + property.Name, open);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectOpenObjectSchemas(item, location + "/[]", open);
            }
        }
    }

    [GeneratedRegex(@"^\| (?<id>[A-Z]+-[0-9]+) \|")]
    private static partial Regex RequirementRow();

    [GeneratedRegex(
        @"(?<id>[A-Z]{2}-[0-9]+(?:\([0-9]+\))?) (?<name>[^();]+?) \((?<status>supports|partial)(?<detail>[^)]*)\)")]
    private static partial Regex Dep5Entry();

    [GeneratedRegex(@"\b[A-Z]+-[0-9]+\b")]
    private static partial Regex RequirementId();

    [GeneratedRegex(@"^(?<file>\S+) \(step ""(?<name>.+)""\)$")]
    private static partial Regex CiStep();

    [GeneratedRegex(@"^#{1,6} (?<text>.+)$")]
    private static partial Regex Heading();

    [GeneratedRegex(@"^public (?:(?:sealed|static|partial|abstract) )*class (?<name>\w+)\b")]
    private static partial Regex TopLevelClass();

    [GeneratedRegex(@"^    \S")]
    private static partial Regex MemberLine();

    [GeneratedRegex(@"^    \[(?:Xunit\.)?(?:Fact|Theory)(?:Attribute)?\s*[(\]]")]
    private static partial Regex TestAttribute();

    [GeneratedRegex(@"^    public (?:static )?(?:async )?(?:void|Task|ValueTask) (?<name>\w+)\(")]
    private static partial Regex PublicMethod();

    private sealed record Dep5Control(string Id, string Name, string Status, string Detail);

    // Relative is the path without its '#' part; Fragment is the text after the '#', and Step a CI step's name.
    private sealed record EvidencePath(string Label, string Relative, string? Fragment, string? Step);
}
