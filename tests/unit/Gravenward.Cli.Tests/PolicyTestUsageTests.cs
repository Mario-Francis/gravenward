using static Gravenward.Cli.Tests.CliRunner;

namespace Gravenward.Cli.Tests;

// POL-10 and VER-4: flags, --help, --expect and exit codes of `gravenward policy test`.
public sealed class PolicyTestUsageTests
{
    private const string _base = "--policy {sample} --method GET --path /api/records/health";
    private const string _helpHint = " (see 'gravenward policy test --help')";

    // Each case: arguments, then the problem the one stderr line must name. Nothing is printed on stdout.
    public static TheoryData<string, string> UsageErrors => new()
    {
        { "", "--policy is required" },
        { "--method GET --path /api/records/health", "--policy is required" },
        { "--policy {sample} --path /api/records/health", "--method is required" },
        { "--policy {sample} --method GET", "--path is required" },
        { _base + " --bogus", "unknown option '--bogus'" },
        { _base + " --Policy {sample}", "unknown option '--Policy'" },
        { _base + " -p", "unknown option '-p'" },
        { _base + " extra", "unexpected argument 7 after 'policy test'" },
        { "--policy {sample} --method GET --path", "--path needs a value" },
        { "--policy {sample} --method --path /api/records/health", "--method needs a value" },
        { _base + " --issuer", "--issuer needs a value" },
        { _base + " --role", "--role needs a value" },
        { _base + " --policy {sample}", "--policy may be given only once" },
        { _base + " --method GET", "--method may be given only once" },
        { _base + " --path /api/records/health", "--path may be given only once" },
        { _base + " --host a.example --host b.example", "--host may be given only once" },
        { _base + " --soap-operation GetPermit --soap-operation GetPermit", "--soap-operation may be given only once" },
        { _base + " --issuer entra --issuer keycloak", "--issuer may be given only once" },
        { _base + " --issuer entra --sub a --sub b", "--sub may be given only once" },
        { _base + " --issuer entra --client a --client b", "--client may be given only once" },
        { _base + " --expect allow --expect allow", "--expect may be given only once" },
        { _base + " --json --json", "--json may be given only once" },
        { _base + " --sub alice", "--sub, --client, --role and --scope need --issuer" },
        { _base + " --client permits-sync-app", "--sub, --client, --role and --scope need --issuer" },
        { _base + " --role VendorSupport", "--sub, --client, --role and --scope need --issuer" },
        { _base + " --scope records.read", "--sub, --client, --role and --scope need --issuer" },
        { _base + " --expect maybe", "--expect must be allow or deny" },
        { _base + " --expect Allow", "--expect must be allow or deny" },
        { _base + " --soap-operation 1Bad", "--soap-operation is not a valid SOAP operation name" },
        { "--policy {sample} --method GET --path /api/records/health?x=1", "--path must not include a query string or fragment" },
        { "--policy {sample} --method GET --path /api/records/health#top", "--path must not include a query string or fragment" },
        { _base + " --soap-operation Get<Permit>", "--soap-operation is not a valid SOAP operation name" },
    };

    [Theory]
    [MemberData(nameof(UsageErrors))]
    public void UsageErrorExits2(string arguments, string problem)
    {
        var result = PolicyTest(arguments);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal($"gravenward: {problem}{_helpHint}{Environment.NewLine}", result.Stderr);
    }

    // The issuer can only be checked once the policy file is loaded, so the CA note comes first.
    [Theory]
    [InlineData("nobody")]
    [InlineData("Entra")]
    public void IssuerNotInThePolicyFileExits2(string issuer)
    {
        var result = PolicyTest($"{_base} --issuer {issuer} --role VendorSupport --expect allow");

        string[] expected = [PolicyTestCommand.CaFilesNote, $"gravenward: --issuer is not an issuer name in the policy file (issuers: entra, keycloak){_helpHint}"];
        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal(expected, result.StderrLines);
    }

    [Theory]
    [InlineData("--method")]
    [InlineData("--path")]
    [InlineData("--policy")]
    [InlineData("--soap-operation")]
    [InlineData("--issuer")]
    [InlineData("--sub")]
    [InlineData("--client")]
    [InlineData("--role")]
    [InlineData("--scope")]
    [InlineData("--expect")]
    public void EmptyValueIsAUsageError(string flag)
    {
        var args = new List<string> { "policy", "test", "--policy", SamplePolicy, "--method", "GET", "--path", "/api/records/health", "--issuer", "entra" };
        var at = args.IndexOf(flag);
        if (at < 0)
        {
            args.Add(flag);
            args.Add(string.Empty);
        }
        else
        {
            args[at + 1] = string.Empty;
        }

        var result = Run(args);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal($"gravenward: {flag} needs a value{_helpHint}{Environment.NewLine}", result.Stderr);
    }

    // A value pasted after '=' (perhaps a token) is never echoed.
    [Fact]
    public void UnknownOptionIsShownWithoutItsValue()
    {
        var result = PolicyTest(_base + " --token=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln");

        Assert.Equal(2, result.ExitCode);
        Assert.Equal($"gravenward: unknown option '--token'{_helpHint}{Environment.NewLine}", result.Stderr);
        Assert.DoesNotContain("eyJ", result.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("--policy {sample} --help")]
    [InlineData("--help --bogus")]
    [InlineData("--method GET --help --method GET")]
    public void HelpPrintsUsageAndExits0(string arguments)
    {
        var result = PolicyTest(arguments);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(PolicyTestCommand.Usage + Environment.NewLine, result.Stdout);
        Assert.Empty(result.Stderr);
        Assert.StartsWith("Usage: gravenward policy test --policy <file> --method <m> --path <p>", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void ProblemBeforeHelpIsStillAUsageError()
    {
        var result = PolicyTest("--bogus --help");

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
    }

    [Theory]
    [InlineData("--expect allow", 0)]
    [InlineData("--expect deny", 1)]
    [InlineData("", 0)]
    public void AllowIsCheckedAgainstExpect(string expect, int exitCode)
    {
        var result = PolicyTest($"{_base} {expect}");

        Assert.Equal(exitCode, result.ExitCode);
        Assert.StartsWith("decision: allow" + Environment.NewLine, result.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--expect deny", 0)]
    [InlineData("--expect allow", 1)]
    [InlineData("", 0)]
    public void DenyIsCheckedAgainstExpect(string expect, int exitCode)
    {
        var result = PolicyTest($"--policy {{sample}} --method GET --path /api/records/R-2001 {expect}");

        Assert.Equal(exitCode, result.ExitCode);
        Assert.StartsWith("decision: deny" + Environment.NewLine, result.Stdout, StringComparison.Ordinal);
    }

    // Exit 1 still prints the decision, and says on stderr what differed.
    [Fact]
    public void MismatchPrintsTheDecisionAndExits1()
    {
        var text = PolicyTest(_base + " --expect deny");
        var json = PolicyTest(_base + " --expect deny --json");

        Assert.Equal(1, text.ExitCode);
        Assert.Contains("rule: health", text.Stdout, StringComparison.Ordinal);
        string[] expected = [PolicyTestCommand.CaFilesNote, "gravenward: expected deny, but the decision is allow"];
        Assert.Equal(expected, text.StderrLines);
        Assert.Equal(1, json.ExitCode);
        Assert.StartsWith("""{"decision":"allow",""", json.Stdout, StringComparison.Ordinal);
    }

    // POL-10: on a SOAP route --soap-operation is required, and it is not allowed on an HTTP route. Both exit 2 before
    // any decision is printed.
    [Theory]
    [InlineData("--policy {sample} --host permits.example.local --method POST --path /PermitService.asmx --issuer keycloak --role VendorSupport --expect allow", "route 'permits-soap' is a SOAP route, so --soap-operation is required")]
    [InlineData("--policy {sample} --host permits.example.local --method POST --path /PermitService.asmx --expect deny --json", "route 'permits-soap' is a SOAP route, so --soap-operation is required")]
    [InlineData("--policy {sample} --host permits.example.local --method GET --path /PermitService.asmx/a/../b", "route 'permits-soap' is a SOAP route, so --soap-operation is required")]
    [InlineData(_base + " --soap-operation GetPermit --expect allow", "route 'records-rest' is an HTTP route, so --soap-operation is not allowed")]
    public void SoapOperationMustFitTheRoute(string arguments, string problem)
    {
        var result = PolicyTest(arguments);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        string[] expected = [PolicyTestCommand.CaFilesNote, $"gravenward: {problem}{_helpHint}"];
        Assert.Equal(expected, result.StderrLines);
    }

    [Theory]
    [InlineData("policy")]
    [InlineData("policy tests")]
    [InlineData("Policy test")]
    [InlineData("test policy")]
    [InlineData("--json")]
    public void UnknownCommandIsAUsageError(string command)
    {
        var result = Run(command.Split(' '));

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Equal(CliApp.NoCommandMessage + Environment.NewLine, result.Stderr);
    }
}
