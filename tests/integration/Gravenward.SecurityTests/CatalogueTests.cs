using System.Reflection;
using System.Text.RegularExpressions;
using Xunit.v3;

namespace Gravenward.SecurityTests;

// TST-6: every case has a stable ID, at least one test tagged with it, and a row in docs/security-tests.md with its
// requirement and description that names each of those tests and no other; no test names an ID the catalogue does not
// have; and the page's Compose smoke table names each Compose security test with the IDs it is tagged with.
public sealed partial class CatalogueTests
{
    private static readonly string _docPath = Path.Combine(AppContext.BaseDirectory, "TestData", "security-tests.md");

    // The Compose suite references no Gravenward project, so its tests are read from their source.
    private static readonly string _smokePath =
        Path.Combine(AppContext.BaseDirectory, "TestData", "SecuritySmokeTests.cs.txt");

    [Fact]
    public void IdsAreWellFormedAndUnique()
    {
        foreach (var securityCase in SecurityCases.All)
        {
            Assert.Matches(CaseId(), securityCase.Id);
            Assert.False(string.IsNullOrWhiteSpace(securityCase.Requirement), securityCase.Id);
            Assert.False(string.IsNullOrWhiteSpace(securityCase.Description), securityCase.Id);
        }

        var duplicates = SecurityCases.All.GroupBy(securityCase => securityCase.Id).Where(group => group.Count() > 1);
        Assert.Empty(duplicates);
    }

    [Fact]
    public void EveryCaseHasATest()
    {
        var tested = TaggedTests().Select(test => test.Id).ToHashSet(StringComparer.Ordinal);

        var untested = SecurityCases.All.Select(securityCase => securityCase.Id).Where(id => !tested.Contains(id));

        Assert.Empty(untested);
    }

    [Fact]
    public void EveryTestNamesAKnownCase()
    {
        var known = SecurityCases.All.Select(securityCase => securityCase.Id).ToHashSet(StringComparer.Ordinal);

        var unknown = TaggedTests()
            .Where(test => !known.Contains(test.Id))
            .Select(test => test.Id + " on " + test.Name);

        Assert.Empty(unknown);
    }

    // A tag on a method that is not a test would count a case as covered when nothing runs it.
    [Fact]
    public void EveryTaggedMethodIsATest()
    {
        var notTests = TaggedTests().Where(test => !test.IsTest).Select(test => test.Name);

        Assert.Empty(notTests);
    }

    [Fact]
    public void EveryCaseIsInTheDocsWithItsRequirementAndTests()
    {
        var rows = DocRows();
        var problems = new List<string>();
        foreach (var securityCase in SecurityCases.All)
        {
            if (!rows.TryGetValue(securityCase.Id, out var row))
            {
                problems.Add(securityCase.Id + " has no row");
                continue;
            }

            if (row.Requirement != securityCase.Requirement)
            {
                problems.Add($"{securityCase.Id}: requirement '{row.Requirement}', not '{securityCase.Requirement}'");
            }

            if (Plain(row.Case) != securityCase.Description)
            {
                problems.Add($"{securityCase.Id}: case '{Plain(row.Case)}', not '{securityCase.Description}'");
            }
        }

        foreach (var id in rows.Keys.Where(id => !SecurityCases.All.Any(securityCase => securityCase.Id == id)))
        {
            problems.Add(id + " is in the docs but not in the catalogue");
        }

        var tagged = TaggedTests();
        foreach (var test in tagged)
        {
            if (rows.TryGetValue(test.Id, out var row) && !ListedTests(row.Tests).Contains(test.Name))
            {
                problems.Add($"{test.Id} does not list `{test.Name}`");
            }
        }

        // A renamed or removed test, or one listed under a case it is not tagged with.
        foreach (var (id, row) in rows)
        {
            foreach (var name in ListedTests(row.Tests))
            {
                if (!tagged.Any(test => test.Id == id && test.Name == name))
                {
                    problems.Add($"{id} lists `{name}`, which is no test tagged {id}");
                }
            }
        }

        Assert.Empty(problems);
    }

    [Fact]
    public void ComposeSmokeTableNamesEachComposeTestWithItsTags()
    {
        var known = SecurityCases.All.Select(securityCase => securityCase.Id).ToHashSet(StringComparer.Ordinal);
        var tests = ComposeSmokeTests();
        var table = ComposeSmokeRows();
        Assert.NotEmpty(tests);

        var problems = new List<string>();
        foreach (var (name, ids) in tests)
        {
            if (!table.TryGetValue(name, out var listed))
            {
                problems.Add($"`{name}` is not in the Compose smoke table");
            }
            else if (!listed.SetEquals(ids))
            {
                problems.Add($"`{name}` is listed with {string.Join(", ", listed.Order(StringComparer.Ordinal))}, "
                    + $"but tagged {string.Join(", ", ids.Order(StringComparer.Ordinal))}");
            }

            problems.AddRange(ids.Where(id => !known.Contains(id)).Select(id => $"`{name}` names unknown {id}"));
        }

        problems.AddRange(table.Keys.Where(name => !tests.ContainsKey(name))
            .Select(name => $"`{name}` is in the Compose smoke table but is no Compose security test"));
        Assert.Empty(problems);
    }

    private static List<TaggedTest> TaggedTests()
    {
        var tests = new List<TaggedTest>();
        foreach (var type in typeof(CatalogueTests).Assembly.GetTypes())
        {
            var methods = type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance
                | BindingFlags.Static | BindingFlags.DeclaredOnly);
            foreach (var method in methods)
            {
                var isTest = method.GetCustomAttributes().Any(attribute => attribute is IFactAttribute);
                foreach (var tag in method.GetCustomAttributes<SecurityCaseAttribute>())
                {
                    tests.Add(new TaggedTest(tag.Id, type.Name + "." + method.Name, isTest));
                }
            }
        }

        return tests;
    }

    // The table rows whose first cell is a case ID: | ID | Requirement | Case | Tests |.
    private static Dictionary<string, DocRow> DocRows()
    {
        var rows = new Dictionary<string, DocRow>(StringComparer.Ordinal);
        foreach (var line in File.ReadLines(_docPath))
        {
            if (!line.StartsWith('|'))
            {
                continue;
            }

            var cells = line.Split('|').Select(cell => cell.Trim()).ToArray();
            if (cells.Length < 6 || !CaseId().IsMatch(cells[1]))
            {
                continue;
            }

            Assert.True(rows.TryAdd(cells[1], new DocRow(cells[2], cells[3], cells[4])), cells[1] + " has two rows");
        }

        return rows;
    }

    // The Compose smoke table's rows: | `SecuritySmokeTests.Method` | ID, ID |.
    private static Dictionary<string, HashSet<string>> ComposeSmokeRows()
    {
        var rows = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var line in File.ReadLines(_docPath))
        {
            var cells = line.Split('|').Select(cell => cell.Trim()).ToArray();
            if (cells.Length != 4 || !cells[1].StartsWith("`SecuritySmokeTests.", StringComparison.Ordinal))
            {
                continue;
            }

            var ids = cells[2].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            Assert.True(rows.TryAdd(cells[1].Trim('`'), [.. ids]), cells[1] + " has two rows");
        }

        return rows;
    }

    // Each test method of SecuritySmokeTests.cs with the IDs of the SecurityCase attributes above it.
    private static Dictionary<string, HashSet<string>> ComposeSmokeTests()
    {
        var tests = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in File.ReadLines(_smokePath))
        {
            if (SecurityCaseTag().Match(line) is { Success: true } tag)
            {
                ids.Add(tag.Groups["id"].Value);
            }
            else if (TestMethod().Match(line) is { Success: true } method && ids.Count > 0)
            {
                tests.Add("SecuritySmokeTests." + method.Groups["name"].Value, ids);
                ids = new(StringComparer.Ordinal);
            }
        }

        return tests;
    }

    // The test names in a Tests cell, each in backticks.
    private static HashSet<string> ListedTests(string cell) =>
        [.. ListedTest().Matches(cell).Select(match => match.Groups["name"].Value)];

    // A Case cell as plain text: without the backticks and Markdown escapes.
    private static string Plain(string cell) =>
        cell.Replace("`", string.Empty, StringComparison.Ordinal)
            .Replace("\\*", "*", StringComparison.Ordinal)
            .Replace("\\_", "_", StringComparison.Ordinal);

    [GeneratedRegex(@"\A(TOK|HDR|P7|P6)-[0-9]+\z")]
    private static partial Regex CaseId();

    [GeneratedRegex(@"`(?<name>[A-Za-z0-9_]+\.[A-Za-z0-9_]+)`")]
    private static partial Regex ListedTest();

    [GeneratedRegex(@"^\s*\[SecurityCase\(""(?<id>[^""]+)""\)\]\s*$")]
    private static partial Regex SecurityCaseTag();

    [GeneratedRegex(@"^\s*public\s+async\s+Task\s+(?<name>[A-Za-z0-9_]+)\(")]
    private static partial Regex TestMethod();

    private sealed record TaggedTest(string Id, string Name, bool IsTest);

    private sealed record DocRow(string Requirement, string Case, string Tests);
}
