using System.Globalization;
using static Gravenward.Cli.Tests.CliRunner;

namespace Gravenward.Cli.Tests;

// POL-10: the policy file gets every POL-9 check except that upstream_ca_file exists and parses, and a note says so.
public sealed class PolicyTestPolicyFileTests : IDisposable
{
    private const string _request = "--policy {policy} --method GET --path /api/items --issuer idp --scope api.read";

    private const string _validPolicy = """
        version: 1
        issuers:
          - name: idp
            authority: https://idp.example.test/realm
            audiences: [gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: https://backend:8443
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """;

    private readonly TempFolder _folder = new();

    // Each case: the valid policy with one change, the problem the message must contain, and its line.
    public static TheoryData<string, string, int> BrokenPolicies => new()
    {
        { _validPolicy.Replace("version: 1", "version: 2", StringComparison.Ordinal), "version must be 1", 1 },
        { _validPolicy + "\ncolour: blue\n", "unknown key 'colour' at the top level", 17 },
        { _validPolicy.Replace("- id: read", "- id: api", StringComparison.Ordinal), "duplicate ID 'api'", 13 },
        { _validPolicy.ReplaceLineEndings("\n").Replace("        methods: [GET]\n", string.Empty, StringComparison.Ordinal), "needs at least one of methods, path or soap_operation", 13 },
        { _validPolicy.Replace("methods: [GET]", "soap_operation: [GetPermit]", StringComparison.Ordinal), "only allowed on routes with protocol: soap", 15 },
        { _validPolicy.Replace("methods: [GET]", "methods: [GET]\n        public: true", StringComparison.Ordinal), "cannot combine public and require", 16 },
        { _validPolicy.Replace("{ scopes: [api.read] }", "{ issuer: other }", StringComparison.Ordinal), "is not an issuer name defined in this file", 16 },
        // The https-only rule for upstream_ca_file still applies (section 6.2).
        {
            _validPolicy.Replace("https://backend:8443", "http://backend:8080\n    upstream_ca_file: /nowhere/ca.pem", StringComparison.Ordinal),
            "'upstream_ca_file' is only allowed when upstream starts with https://",
            11
        },
        { _validPolicy.Replace("https://backend:8443", "https://backend:8443\n    upstream_ca_file: ''", StringComparison.Ordinal), "'upstream_ca_file' must not be empty", 11 },
    };

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        _folder.Dispose();
    }

    [Theory]
    [MemberData(nameof(BrokenPolicies))]
    public void PolicyThatFailsPol9Exits2(string yaml, string problem, int line)
    {
        var path = _folder.WriteFile("policy.yaml", yaml.ReplaceLineEndings("\n"));

        var result = PolicyTest(_request + " --expect allow", path);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        var error = Assert.Single(result.StderrLines);
        Assert.StartsWith(string.Create(CultureInfo.InvariantCulture, $"gravenward: policy error: {path}:{line}: "), error, StringComparison.Ordinal);
        Assert.Contains(problem, error, StringComparison.Ordinal);
    }

    [Fact]
    public void BrokenPolicyMessageMatchesTheGateway()
    {
        var path = _folder.WriteFile("broken.yaml", "version: 2\nroutes: []\n");

        var result = PolicyTest(_request, path);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal($"gravenward: policy error: {path}:1: version must be 1{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void MissingPolicyFileExits2()
    {
        var path = Path.Combine(_folder.Root, "no-such-policy.yaml");

        var result = PolicyTest(_request, path);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal($"gravenward: policy error: {path}: file not found{Environment.NewLine}", result.Stderr);
    }

    [Fact]
    public void PolicyWithoutCaFilesPrintsNoNote()
    {
        var path = _folder.WriteFile("policy.yaml", _validPolicy);

        var result = PolicyTest(_request + " --expect allow", path);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("rule: read", result.Stdout, StringComparison.Ordinal);
        Assert.Empty(result.Stderr);
    }

    // The CA file does not exist, which would stop the gateway; policy test loads the file and says it did not check.
    [Theory]
    [InlineData("missing.pem")]
    [InlineData("not-a-cert.pem")]
    public void CaFileIsNotCheckedAndTheNoteSaysSo(string caFile)
    {
        _folder.WriteFile("not-a-cert.pem", "this file holds no certificate\n");
        var caPath = Path.Combine(_folder.Root, caFile);
        var yaml = _validPolicy.Replace("https://backend:8443", $"https://backend:8443\n    upstream_ca_file: '{caPath}'", StringComparison.Ordinal);
        var path = _folder.WriteFile("policy.yaml", yaml.ReplaceLineEndings("\n"));

        var text = PolicyTest(_request + " --expect allow", path);
        var json = PolicyTest(_request + " --expect allow --json", path);

        Assert.Equal(0, text.ExitCode);
        Assert.Contains("rule: read", text.Stdout, StringComparison.Ordinal);
        Assert.Equal(PolicyTestCommand.CaFilesNote + Environment.NewLine, text.Stderr);
        Assert.Equal(0, json.ExitCode);
        Assert.Equal(PolicyTestCommand.CaFilesNote + Environment.NewLine, json.Stderr);
    }

    [Fact]
    public void SamplePolicyPrintsTheNoteOnce()
    {
        var result = PolicyTest("--policy {sample} --method GET --path /api/records/health --expect allow");

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(
            "gravenward: note: upstream_ca_file files were not checked; the gateway checks them at startup" + Environment.NewLine,
            result.Stderr);
    }
}
