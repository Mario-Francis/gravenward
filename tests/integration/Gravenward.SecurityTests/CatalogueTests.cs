using System.Reflection;
using System.Text.RegularExpressions;
using Xunit.v3;

namespace Gravenward.SecurityTests;

// TST-6: every case has a stable ID, at least one test tagged with it, and a row in docs/security-tests.md that names
// each of those tests; no test names an ID the catalogue does not have.
public sealed partial class CatalogueTests
{
    private static readonly string _docPath = Path.Combine(AppContext.BaseDirectory, "TestData", "security-tests.md");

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
        }

        foreach (var id in rows.Keys.Where(id => !SecurityCases.All.Any(securityCase => securityCase.Id == id)))
        {
            problems.Add(id + " is in the docs but not in the catalogue");
        }

        foreach (var test in TaggedTests())
        {
            var listed = "`" + test.Name + "`";
            if (rows.TryGetValue(test.Id, out var row) && !row.Tests.Contains(listed, StringComparison.Ordinal))
            {
                problems.Add($"{test.Id} does not list `{test.Name}`");
            }
        }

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

            Assert.True(rows.TryAdd(cells[1], new DocRow(cells[2], cells[4])), cells[1] + " has two rows");
        }

        return rows;
    }

    [GeneratedRegex(@"\A(TOK|HDR|P7|P6)-[0-9]+\z")]
    private static partial Regex CaseId();

    private sealed record TaggedTest(string Id, string Name, bool IsTest);

    private sealed record DocRow(string Requirement, string Tests);
}
