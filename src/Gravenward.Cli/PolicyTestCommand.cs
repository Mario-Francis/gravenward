using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;

namespace Gravenward.Cli;

/// <summary>
/// POL-10: <c>gravenward policy test</c>. Runs the decision engine (section 6.3) on a request described by flags, with
/// no network and no gateway. Exit codes follow VER-4.
/// </summary>
internal static class PolicyTestCommand
{
    /// <summary>A valid host name that matches only routes without <c>match.host</c> (unless a route names it).</summary>
    public const string DefaultHost = "localhost";

    public const string CaFilesNote =
        "gravenward: note: upstream_ca_file files were not checked; the gateway checks them at startup";

    public const string Usage = """
        Usage: gravenward policy test --policy <file> --method <m> --path <p> [options]

        Prints the decision the gateway would make for one request, without running the gateway.

          --policy <file>        Policy file (required). Checked as at gateway startup (POL-9), except that
                                 upstream_ca_file files are not opened.
          --method <m>           HTTP method, compared as given (required).
          --path <p>             Request path, taken as already decoded (required).
          --host <h>             Host header (default: localhost, which matches only routes without match.host).
          --soap-operation <op>  SOAP Body operation. Required on SOAP routes, not allowed on HTTP routes.
          --issuer <name>        Act as an already validated token from this issuer in the policy file.
                                 Without it the request carries no token.
          --sub <s>              Token subject (needs --issuer).
          --client <c>           Token client ID (needs --issuer).
          --role <r>             Token role; repeatable (needs --issuer).
          --scope <s>            Token scope; repeatable (needs --issuer).
          --json                 Print one JSON object instead of text lines.
          --expect allow|deny    Exit 1 when the decision differs.
          --help                 Print this help.

        Exit codes: 0 a decision was printed, 1 it differs from --expect, 2 usage or policy error.
        """;

    private const string _help = "--help";
    private const string _json = "--json";
    private const string _policy = "--policy";
    private const string _method = "--method";
    private const string _path = "--path";
    private const string _host = "--host";
    private const string _soapOperation = "--soap-operation";
    private const string _issuer = "--issuer";
    private const string _sub = "--sub";
    private const string _client = "--client";
    private const string _role = "--role";
    private const string _scope = "--scope";
    private const string _expect = "--expect";
    private const string _allow = "allow";
    private const string _deny = "deny";
    private const string _anonymous = "anonymous";
    private const int _maxShownOptionLength = 40;

    private static readonly PolicyLoadOptions _withoutCaFiles = new() { CheckUpstreamCaFiles = false };

    // args are the arguments after "policy test". Returns the process exit code.
    public static int Run(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        var options = new Options();
        if (Parse(args, options) is { } parseProblem)
        {
            return UsageError(stderr, parseProblem);
        }

        if (options.Help)
        {
            stdout.WriteLine(Usage);
            return 0;
        }

        if (options.PolicyPath is not { } policyPath)
        {
            return UsageError(stderr, $"{_policy} is required");
        }

        if (options.Method is not { } method)
        {
            return UsageError(stderr, $"{_method} is required");
        }

        if (options.Path is not { } path)
        {
            return UsageError(stderr, $"{_path} is required");
        }

        // The gateway never sees a query or fragment in the path it checks, so neither may be given here.
        if (path.Contains('?', StringComparison.Ordinal) || path.Contains('#', StringComparison.Ordinal))
        {
            return UsageError(stderr, $"{_path} must not include a query string or fragment");
        }

        if (options.Issuer is null
            && (options.Subject is not null || options.Client is not null || options.Roles.Count > 0 || options.Scopes.Count > 0))
        {
            return UsageError(stderr, $"{_sub}, {_client}, {_role} and {_scope} need {_issuer}");
        }

        if (options.SoapOperation is { } givenOperation && !PolicyText.IsValidSoapOperation(givenOperation))
        {
            return UsageError(stderr, $"{_soapOperation} is not a valid SOAP operation name");
        }

        GatewayPolicy policy;
        try
        {
            policy = PolicyLoader.Load(policyPath, _withoutCaFiles);
        }
        catch (PolicyLoadException ex)
        {
            // The same line as the gateway prints at startup.
            stderr.WriteLine($"gravenward: policy error: {ex.Message}");
            return CliApp.UsageError;
        }

        if (policy.Routes.Any(route => route.UpstreamCaFile is not null))
        {
            stderr.WriteLine(CaFilesNote);
        }

        if (options.Issuer is { } issuerName
            && !policy.Issuers.Any(issuer => string.Equals(issuer.Name, issuerName, StringComparison.Ordinal)))
        {
            // The value isn't echoed, in case a token was pasted into it.
            var names = string.Join(", ", policy.Issuers.Select(issuer => issuer.Name));
            return UsageError(stderr, $"{_issuer} is not an issuer name in the policy file (issuers: {names})");
        }

        var request = new DecisionRequest
        {
            Host = options.Host ?? DefaultHost,
            Method = method,
            Path = path,
            SoapOperation = options.SoapOperation,
        };

        // With --issuer the flags stand for a token that already passed every IDN check; without it there is no token.
        var authentication = options.Issuer is { } name
            ? AuthenticationResult.Success(new Caller(name, options.Subject, options.Client, options.Roles, options.Scopes))
            : AuthenticationResult.Failure("missing_token");

        // Nothing here waits on I/O: the authenticator answers at once and no body is read.
        var decision = new DecisionEngine(policy)
            .DecideAsync(request, new GivenCaller(authentication), CancellationToken.None)
            .GetAwaiter()
            .GetResult();

        // The route is known only once the engine has chosen it.
        if (decision.Route is { Protocol: RouteProtocol.Soap } soapRoute && options.SoapOperation is null)
        {
            return UsageError(stderr, $"route '{soapRoute.Id}' is a SOAP route, so {_soapOperation} is required");
        }

        if (decision.Route is { Protocol: RouteProtocol.Http } httpRoute && options.SoapOperation is not null)
        {
            return UsageError(stderr, $"route '{httpRoute.Id}' is an HTTP route, so {_soapOperation} is not allowed");
        }

        if (options.Json)
        {
            WriteJson(decision, stdout);
        }
        else
        {
            WriteText(decision, stdout);
        }

        if (options.ExpectAllow is { } expectAllow && expectAllow != decision.IsAllowed)
        {
            stderr.WriteLine($"gravenward: expected {Word(expectAllow)}, but the decision is {Word(decision.IsAllowed)}");
            return CliApp.Mismatch;
        }

        return 0;
    }

    // Returns the problem, or null. Stops at --help, so the help is printed whatever follows it.
    private static string? Parse(IReadOnlyList<string> args, Options options)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Count; i++)
        {
            var flag = args[i];
            switch (flag)
            {
                case _help:
                    options.Help = true;
                    return null;

                case _json:
                    if (!seen.Add(flag))
                    {
                        return $"{flag} may be given only once";
                    }

                    options.Json = true;
                    continue;

                case _role or _scope:
                    break;

                case _policy or _method or _path or _host or _soapOperation or _issuer or _sub or _client or _expect:
                    if (!seen.Add(flag))
                    {
                        return $"{flag} may be given only once";
                    }

                    break;

                default:
                    return flag.StartsWith('-')
                        ? $"unknown option '{ShowOption(flag)}'"
                        : string.Create(CultureInfo.InvariantCulture, $"unexpected argument {i + 1} after 'policy test'");
            }

            // A value that starts with "--" is taken as a forgotten value, not as the value.
            if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                return $"{flag} needs a value";
            }

            var value = args[++i];

            // An empty --host is kept: the section 6.2 host rules deny it with invalid_host.
            if (value.Length == 0 && flag != _host)
            {
                return $"{flag} needs a value";
            }

            switch (flag)
            {
                case _policy:
                    options.PolicyPath = value;
                    break;
                case _method:
                    options.Method = value;
                    break;
                case _path:
                    options.Path = value;
                    break;
                case _host:
                    options.Host = value;
                    break;
                case _soapOperation:
                    options.SoapOperation = value;
                    break;
                case _issuer:
                    options.Issuer = value;
                    break;
                case _sub:
                    options.Subject = value;
                    break;
                case _client:
                    options.Client = value;
                    break;
                case _role:
                    options.Roles.Add(value);
                    break;
                case _scope:
                    options.Scopes.Add(value);
                    break;
                case _expect:
                    switch (value)
                    {
                        case _allow:
                            options.ExpectAllow = true;
                            break;
                        case _deny:
                            options.ExpectAllow = false;
                            break;
                        default:
                            return $"{_expect} must be {_allow} or {_deny}";
                    }

                    break;
            }
        }

        return null;
    }

    // Only the option name is shown, never a value after '=', and capped, in case a token was pasted there.
    private static string ShowOption(string flag)
    {
        var equals = flag.IndexOf('=', StringComparison.Ordinal);
        return PolicyText.Show(equals < 0 ? flag : flag[..equals], _maxShownOptionLength);
    }

    private static int UsageError(TextWriter stderr, string problem)
    {
        stderr.WriteLine($"gravenward: {problem} (see 'gravenward policy test --help')");
        return CliApp.UsageError;
    }

    private static string Word(bool allowed) => allowed ? _allow : _deny;

    // Subject and client are never printed: the output says which rule decided, not who the caller was.
    private static string? CallerName(Caller? caller) => caller switch
    {
        { IsAnonymous: true } => _anonymous,
        { } known => known.Issuer,
        null => null,
    };

    private static void WriteText(Decision decision, TextWriter stdout)
    {
        stdout.WriteLine($"decision: {Word(decision.IsAllowed)}");
        stdout.WriteLine($"reason: {decision.Reason}");
        stdout.WriteLine(string.Create(CultureInfo.InvariantCulture, $"status: {decision.StatusCode}"));
        if (decision.Route is { } route)
        {
            stdout.WriteLine($"route: {route.Id}");
        }

        if (decision.Rule is { } rule)
        {
            stdout.WriteLine($"rule: {rule.Id}");
        }

        if (decision.Operation is { } operation)
        {
            stdout.WriteLine($"operation: {operation}");
        }

        if (CallerName(decision.Caller) is { } caller)
        {
            stdout.WriteLine($"caller: {caller}");
        }
    }

    private static void WriteJson(Decision decision, TextWriter stdout)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var json = new Utf8JsonWriter(buffer);
        json.WriteStartObject();
        json.WriteString("decision", Word(decision.IsAllowed));
        json.WriteString("reason", decision.Reason);
        json.WriteNumber("status", decision.StatusCode);
        if (decision.Route is { } route)
        {
            json.WriteString("route", route.Id);
        }

        if (decision.Rule is { } rule)
        {
            json.WriteString("rule", rule.Id);
        }

        if (decision.Operation is { } operation)
        {
            json.WriteString("operation", operation);
        }

        if (CallerName(decision.Caller) is { } caller)
        {
            json.WriteString("caller", caller);
        }

        json.WriteEndObject();
        json.Flush();
        stdout.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
    }

    private sealed class Options
    {
        public bool Help { get; set; }

        public bool Json { get; set; }

        public string? PolicyPath { get; set; }

        public string? Method { get; set; }

        public string? Path { get; set; }

        public string? Host { get; set; }

        public string? SoapOperation { get; set; }

        public string? Issuer { get; set; }

        public string? Subject { get; set; }

        public string? Client { get; set; }

        public List<string> Roles { get; } = [];

        public List<string> Scopes { get; } = [];

        public bool? ExpectAllow { get; set; }
    }

    private sealed class GivenCaller(AuthenticationResult result) : ICallerAuthenticator
    {
        public Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken) => Task.FromResult(result);
    }
}
