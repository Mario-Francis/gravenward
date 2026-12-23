using System.Collections.Frozen;
using System.Globalization;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Gravenward.Core.Policy;

/// <summary>
/// Walks the YAML representation model by hand, so every node's line is known and unknown keys are caught strictly.
/// One instance reads one file.
/// </summary>
internal sealed class PolicyParser
{
    private static readonly string[] _topLevelKeys = ["version", "issuers", "routes"];
    private static readonly string[] _issuerKeys = ["name", "authority", "audiences", "claims"];
    private static readonly string[] _claimsKeys = ["subject", "client", "roles", "scopes"];
    private static readonly string[] _routeKeys =
    [
        "id", "match", "upstream", "upstream_ca_file", "protocol", "timeout_seconds", "max_body_mb",
        "forward_token", "case_sensitive_paths", "allow_tilde_digit", "rules",
    ];
    private static readonly string[] _matchKeys = ["host", "path_prefix"];
    private static readonly string[] _ruleKeys = ["id", "effect", "methods", "path", "soap_operation", "public", "require"];
    private static readonly string[] _requireKeys = ["roles", "scopes", "client", "issuer"];
    private static readonly string[] _httpMethods = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

    // YamlDotNet's syntax messages hold only the library's own wording and the offending token.
    private const int _maxYamlMessageLength = 200;

    private readonly string _filePath;
    private readonly bool _checkUpstreamCaFiles;

    // Routes and rules share one ID namespace (section 6.2).
    private readonly HashSet<string> _ids = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IssuerPolicy> _issuers = new(StringComparer.Ordinal);

    public PolicyParser(string filePath, bool checkUpstreamCaFiles)
    {
        _filePath = filePath;
        _checkUpstreamCaFiles = checkUpstreamCaFiles;
    }

    public GatewayPolicy Parse(string text, string sha256)
    {
        var root = LoadRoot(text);
        var fields = ReadFields(root, "at the top level", _topLevelKeys);

        ReadVersion(Required(fields, root, "version", "the top level"));

        // Issuers are read before routes whatever the key order, so require.issuer can be checked.
        List<IssuerPolicy> issuers = fields.TryGetValue("issuers", out var issuersNode) ? ReadIssuers(issuersNode) : [];
        var routes = ReadRoutes(Required(fields, root, "routes", "the top level"));

        return new GatewayPolicy
        {
            FilePath = _filePath,
            Sha256 = sha256,
            Issuers = issuers.AsReadOnly(),
            Routes = routes.AsReadOnly(),
        };
    }

    private YamlMappingNode LoadRoot(string text)
    {
        var stream = new YamlStream();
        try
        {
            using var reader = new StringReader(text);
            stream.Load(reader);
        }
        catch (YamlException ex)
        {
            throw YamlError(ex);
        }

        if (stream.Documents.Count == 0)
        {
            throw Fail(null, "the file contains no YAML document");
        }

        if (stream.Documents.Count > 1)
        {
            throw Fail(stream.Documents[1].RootNode, "the file must contain exactly one YAML document");
        }

        var root = stream.Documents[0].RootNode;
        CheckTag(root);
        return root as YamlMappingNode ?? throw Fail(root, "the top level must be a mapping");
    }

    private PolicyLoadException YamlError(YamlException ex)
    {
        // Mark lines are 1-based, so an error at the very first byte is line 1.
        var line = ToLine(ex.Start.Line);

        const string duplicatePrefix = "Duplicate key ";
        var problem = ex.Message.StartsWith(duplicatePrefix, StringComparison.Ordinal)
            ? $"duplicate key '{PolicyText.Show(ex.Message[duplicatePrefix.Length..])}'"
            : $"invalid YAML: {PolicyText.Show(ex.Message, _maxYamlMessageLength)}";

        return new PolicyLoadException(_filePath, line, problem, ex);
    }

    private void ReadVersion(YamlNode node)
    {
        if (ReadWholeNumber(node, "version") != 1)
        {
            throw Fail(node, "version must be 1");
        }
    }

    private List<IssuerPolicy> ReadIssuers(YamlNode node)
    {
        var sequence = Sequence(node, "issuers");
        var issuers = new List<IssuerPolicy>(sequence.Children.Count);
        foreach (var item in sequence.Children)
        {
            var mapping = Item(item, "issuer");
            var fields = ReadFields(mapping, "in an issuer", _issuerKeys);

            var nameNode = Required(fields, mapping, "name", "an issuer");
            var name = ReadString(nameNode, "name");
            if (!PolicyText.IsValidId(name))
            {
                throw Fail(nameNode, $"issuer name '{PolicyText.Show(name)}' may only use letters, numbers, '-' and '_'");
            }

            if (_issuers.ContainsKey(name))
            {
                throw Fail(nameNode, $"duplicate issuer name '{name}'");
            }

            var authority = ReadHttpUrl(Required(fields, mapping, "authority", "an issuer"), "authority");
            var audiences = ReadStringList(Required(fields, mapping, "audiences", "an issuer"), "audiences");
            var claims = fields.TryGetValue("claims", out var claimsNode) ? ReadClaims(claimsNode) : ClaimMapping.Defaults;

            var issuer = new IssuerPolicy
            {
                Name = name,
                Authority = authority,
                Audiences = audiences.AsReadOnly(),
                Claims = claims,
            };
            _issuers.Add(name, issuer);
            issuers.Add(issuer);
        }

        return issuers;
    }

    private ClaimMapping ReadClaims(YamlNode node)
    {
        var mapping = Mapping(node, "claims");
        var fields = ReadFields(mapping, "in claims", _claimsKeys);
        var defaults = ClaimMapping.Defaults;
        return new ClaimMapping
        {
            Subject = ReadClaim(fields, "subject", defaults.Subject),
            Client = ReadClaim(fields, "client", defaults.Client),
            Roles = ReadClaim(fields, "roles", defaults.Roles),
            Scopes = ReadClaim(fields, "scopes", defaults.Scopes),
        };
    }

    private IReadOnlyList<string> ReadClaim(Dictionary<string, YamlNode> fields, string key, IReadOnlyList<string> fallback)
    {
        return fields.TryGetValue(key, out var node) ? ReadStringOrList(node, key).AsReadOnly() : fallback;
    }

    private List<RoutePolicy> ReadRoutes(YamlNode node)
    {
        var sequence = Sequence(node, "routes");
        if (sequence.Children.Count == 0)
        {
            throw Fail(node, "'routes' must list at least one route");
        }

        var routes = new List<RoutePolicy>(sequence.Children.Count);
        foreach (var item in sequence.Children)
        {
            var (route, prefixNode) = ReadRoute(item);
            CheckNotDuplicateRoute(routes, route, prefixNode);
            routes.Add(route);
        }

        return routes;
    }

    private (RoutePolicy Route, YamlNode PrefixNode) ReadRoute(YamlNode item)
    {
        var mapping = Item(item, "route");
        var fields = ReadFields(mapping, "in a route", _routeKeys);

        var id = ReadId(Required(fields, mapping, "id", "a route"));

        var match = Mapping(Required(fields, mapping, "match", "a route"), "match");
        var matchFields = ReadFields(match, "in match", _matchKeys);
        string? host = null;
        if (matchFields.TryGetValue("host", out var hostNode))
        {
            var hostText = ReadString(hostNode, "host");
            var hostProblem = PolicyText.CheckHost(hostText);
            if (hostProblem is not null)
            {
                throw Fail(hostNode, hostProblem);
            }

            host = hostText.ToLowerInvariant();
        }

        var prefixNode = Required(matchFields, match, "path_prefix", "match");
        var prefix = ReadString(prefixNode, "path_prefix");
        var prefixProblem = PolicyText.CheckPath(prefix, "path_prefix", allowWildcards: false);
        if (prefixProblem is not null)
        {
            throw Fail(prefixNode, prefixProblem);
        }

        var upstream = ReadHttpUrl(Required(fields, mapping, "upstream", "a route"), "upstream");
        var protocol = ReadProtocol(Required(fields, mapping, "protocol", "a route"));

        string? caFile = null;
        if (fields.TryGetValue("upstream_ca_file", out var caNode))
        {
            caFile = ReadString(caNode, "upstream_ca_file");
            if (upstream.Scheme != Uri.UriSchemeHttps)
            {
                throw Fail(caNode, "'upstream_ca_file' is only allowed when upstream starts with https://");
            }

            if (_checkUpstreamCaFiles)
            {
                CheckCaFile(caNode, caFile);
            }
        }

        var timeout = fields.TryGetValue("timeout_seconds", out var timeoutNode)
            ? ReadPositiveNumber(timeoutNode, "timeout_seconds")
            : RoutePolicy.DefaultTimeoutSeconds;
        var maxBody = fields.TryGetValue("max_body_mb", out var maxBodyNode)
            ? ReadPositiveNumber(maxBodyNode, "max_body_mb")
            : RoutePolicy.DefaultMaxBodyMb;
        var forwardToken = fields.TryGetValue("forward_token", out var forwardNode) && ReadBool(forwardNode, "forward_token");
        var caseSensitive = fields.TryGetValue("case_sensitive_paths", out var caseNode) && ReadBool(caseNode, "case_sensitive_paths");
        var allowTildeDigit = fields.TryGetValue("allow_tilde_digit", out var tildeNode) && ReadBool(tildeNode, "allow_tilde_digit");

        var rules = ReadRules(Required(fields, mapping, "rules", "a route"), protocol);

        var route = new RoutePolicy
        {
            Id = id,
            Host = host,
            PathPrefix = prefix,
            Upstream = upstream,
            UpstreamCaFile = caFile,
            Protocol = protocol,
            TimeoutSeconds = timeout,
            MaxBodyMb = maxBody,
            ForwardToken = forwardToken,
            CaseSensitivePaths = caseSensitive,
            AllowTildeDigit = allowTildeDigit,
            Rules = rules.AsReadOnly(),
        };
        return (route, prefixNode);
    }

    private void CheckNotDuplicateRoute(List<RoutePolicy> earlier, RoutePolicy route, YamlNode prefixNode)
    {
        var prefix = PolicyText.TrimOneTrailingSlash(route.PathPrefix);
        foreach (var other in earlier)
        {
            // Hosts are stored in lower case; null equals null (both routes match any host).
            if (!string.Equals(other.Host, route.Host, StringComparison.Ordinal))
            {
                continue;
            }

            var comparison = other.CaseSensitivePaths && route.CaseSensitivePaths
                ? StringComparison.Ordinal
                : StringComparison.OrdinalIgnoreCase;
            if (string.Equals(PolicyText.TrimOneTrailingSlash(other.PathPrefix), prefix, comparison))
            {
                throw Fail(prefixNode, $"route '{route.Id}' has the same host and path_prefix as route '{other.Id}'");
            }
        }
    }

    private void CheckCaFile(YamlNode node, string path)
    {
        var shown = PolicyText.Show(path);

        // No File.Exists pre-check: read once and map the failure, so there is no gap between check and read.
        string pem;
        try
        {
            pem = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new PolicyLoadException(_filePath, ToLine(node.Start.Line), $"upstream_ca_file '{shown}' was not found", ex);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException)
        {
            // On Linux, reading a directory throws UnauthorizedAccessException.
            throw new PolicyLoadException(_filePath, ToLine(node.Start.Line), $"upstream_ca_file '{shown}' cannot be read", ex);
        }

        switch (PolicyText.CountPemCertificates(pem))
        {
            case null:
                throw Fail(node, $"upstream_ca_file '{shown}' has a PEM block that is incomplete or does not parse");
            case 0:
                throw Fail(node, $"upstream_ca_file '{shown}' does not contain a valid PEM certificate");
        }
    }

    private List<PolicyRule> ReadRules(YamlNode node, RouteProtocol protocol)
    {
        var sequence = Sequence(node, "rules");
        if (sequence.Children.Count == 0)
        {
            throw Fail(node, "'rules' must list at least one rule");
        }

        var rules = new List<PolicyRule>(sequence.Children.Count);
        foreach (var item in sequence.Children)
        {
            rules.Add(ReadRule(item, protocol));
        }

        return rules;
    }

    private PolicyRule ReadRule(YamlNode item, RouteProtocol protocol)
    {
        var mapping = Item(item, "rule");
        var fields = ReadFields(mapping, "in a rule", _ruleKeys);

        var id = ReadId(Required(fields, mapping, "id", "a rule"));
        var effect = ReadEffect(Required(fields, mapping, "effect", "a rule"));

        FrozenSet<string>? methods = null;
        if (fields.TryGetValue("methods", out var methodsNode))
        {
            methods = ReadMethods(methodsNode);
        }

        string? path = null;
        if (fields.TryGetValue("path", out var pathNode))
        {
            path = ReadString(pathNode, "path");
            var pathProblem = PolicyText.CheckPath(path, "path", allowWildcards: true);
            if (pathProblem is not null)
            {
                throw Fail(pathNode, pathProblem);
            }
        }

        List<string>? soapOperations = null;
        if (fields.TryGetValue("soap_operation", out var soapNode))
        {
            if (protocol != RouteProtocol.Soap)
            {
                throw Fail(soapNode, "'soap_operation' is only allowed on routes with protocol: soap");
            }

            soapOperations = ReadSoapOperations(soapNode);
        }

        var isPublic = false;
        YamlNode? publicNode = null;
        if (fields.TryGetValue("public", out var foundPublic))
        {
            publicNode = foundPublic;
            isPublic = ReadBool(foundPublic, "public");
        }

        RuleRequirement? requirement = null;
        if (fields.TryGetValue("require", out var requireNode))
        {
            requirement = ReadRequirement(requireNode);
        }

        if (methods is null && path is null && soapOperations is null)
        {
            throw Fail(mapping, $"rule '{id}' needs at least one of methods, path or soap_operation");
        }

        if (effect == RuleEffect.Deny && publicNode is not null)
        {
            throw Fail(publicNode, $"'public' is not allowed on deny rule '{id}'");
        }

        if (effect == RuleEffect.Allow)
        {
            // POL-9: public combined with require is an error, whatever the value of public.
            if (publicNode is not null && requirement is not null)
            {
                throw Fail(publicNode, $"rule '{id}' cannot combine public and require");
            }

            if (requirement is null && !isPublic)
            {
                throw Fail(mapping, $"allow rule '{id}' needs require or public: true");
            }
        }

        return new PolicyRule
        {
            Id = id,
            Effect = effect,
            Methods = methods,
            Path = path,
            SoapOperations = soapOperations?.AsReadOnly(),
            IsPublic = isPublic,
            Requirement = requirement,
        };
    }

    private FrozenSet<string> ReadMethods(YamlNode node)
    {
        var sequence = NonEmptySequence(node, "methods");
        var methods = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in sequence.Children)
        {
            var method = ReadString(item, "methods").ToUpperInvariant();
            if (!_httpMethods.Contains(method))
            {
                throw Fail(item, $"unknown method '{PolicyText.Show(method)}' (allowed: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS)");
            }

            if (!methods.Add(method))
            {
                throw Fail(item, $"duplicate method '{method}'");
            }
        }

        return methods.ToFrozenSet(StringComparer.Ordinal);
    }

    private List<string> ReadSoapOperations(YamlNode node)
    {
        var sequence = NonEmptySequence(node, "soap_operation");
        var operations = new List<string>(sequence.Children.Count);
        foreach (var item in sequence.Children)
        {
            var operation = ReadString(item, "soap_operation");
            if (!PolicyText.IsValidSoapOperation(operation))
            {
                throw Fail(item, $"'{PolicyText.Show(operation)}' is not a valid SOAP operation name");
            }

            operations.Add(operation);
        }

        return operations;
    }

    private RuleRequirement ReadRequirement(YamlNode node)
    {
        var mapping = Mapping(node, "require");
        var fields = ReadFields(mapping, "in require", _requireKeys);
        if (fields.Count == 0)
        {
            // Fail-safe: an empty require would otherwise read as "no conditions".
            throw Fail(node, "require must list at least one condition");
        }

        string? issuer = null;
        if (fields.TryGetValue("issuer", out var issuerNode))
        {
            issuer = ReadString(issuerNode, "issuer");
            if (!_issuers.ContainsKey(issuer))
            {
                throw Fail(issuerNode, $"require.issuer '{PolicyText.Show(issuer)}' is not an issuer name defined in this file");
            }
        }

        return new RuleRequirement
        {
            Roles = fields.TryGetValue("roles", out var rolesNode) ? ReadStringList(rolesNode, "roles").AsReadOnly() : null,
            Scopes = fields.TryGetValue("scopes", out var scopesNode) ? ReadStringList(scopesNode, "scopes").AsReadOnly() : null,
            Clients = fields.TryGetValue("client", out var clientNode) ? ReadStringOrList(clientNode, "client").AsReadOnly() : null,
            Issuer = issuer,
        };
    }

    private string ReadId(YamlNode node)
    {
        var id = ReadString(node, "id");
        if (!PolicyText.IsValidId(id))
        {
            throw Fail(node, $"ID '{PolicyText.Show(id)}' may only use letters, numbers, '-' and '_'");
        }

        if (!_ids.Add(id))
        {
            throw Fail(node, $"duplicate ID '{id}'");
        }

        return id;
    }

    private RouteProtocol ReadProtocol(YamlNode node)
    {
        return ReadString(node, "protocol") switch
        {
            "soap" => RouteProtocol.Soap,
            "http" => RouteProtocol.Http,
            _ => throw Fail(node, "'protocol' must be soap or http"),
        };
    }

    private RuleEffect ReadEffect(YamlNode node)
    {
        return ReadString(node, "effect") switch
        {
            "allow" => RuleEffect.Allow,
            "deny" => RuleEffect.Deny,
            _ => throw Fail(node, "'effect' must be allow or deny"),
        };
    }

    // OPS-4: the policy file holds no secrets, so user info is refused. Problems never echo the URL, which could hold one.
    private Uri ReadHttpUrl(YamlNode node, string key)
    {
        var text = ReadString(node, key);
        var schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0
            || !Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || uri.Host.Length == 0)
        {
            throw Fail(node, $"'{key}' must be an absolute http:// or https:// URL");
        }

        var afterScheme = text.AsSpan(schemeEnd + 3);
        var authorityEnd = afterScheme.IndexOfAny('/', '?', '#');
        var authority = authorityEnd < 0 ? afterScheme : afterScheme[..authorityEnd];
        if (authority.Contains('@') || uri.UserInfo.Length > 0)
        {
            throw Fail(node, $"'{key}' must not contain user info (user:password@)");
        }

        if (text.Contains('?'))
        {
            throw Fail(node, $"'{key}' must not contain a query string");
        }

        if (text.Contains('#'))
        {
            throw Fail(node, $"'{key}' must not contain a fragment");
        }

        return uri;
    }

    private Dictionary<string, YamlNode> ReadFields(YamlMappingNode mapping, string location, string[] allowedKeys)
    {
        var fields = new Dictionary<string, YamlNode>(StringComparer.Ordinal);
        foreach (var (keyNode, valueNode) in mapping.Children)
        {
            CheckTag(keyNode);
            if (keyNode is not YamlScalarNode { Value: { Length: > 0 } key })
            {
                throw Fail(keyNode, $"keys {location} must be plain names");
            }

            if (!allowedKeys.Contains(key))
            {
                throw Fail(keyNode, $"unknown key '{PolicyText.Show(key)}' {location}");
            }

            // YamlDotNet already rejects most duplicates while parsing; this also covers keys it treats as different.
            if (!fields.TryAdd(key, valueNode))
            {
                throw Fail(keyNode, $"duplicate key '{key}'");
            }
        }

        return fields;
    }

    private YamlNode Required(Dictionary<string, YamlNode> fields, YamlNode owner, string key, string context)
    {
        return fields.TryGetValue(key, out var node) ? node : throw Fail(owner, $"{context} is missing required key '{key}'");
    }

    private YamlMappingNode Item(YamlNode node, string what)
    {
        CheckTag(node);
        return node as YamlMappingNode ?? throw Fail(node, $"each {what} must be a mapping");
    }

    private YamlMappingNode Mapping(YamlNode node, string key)
    {
        CheckTag(node);
        return node as YamlMappingNode ?? throw Fail(node, $"'{key}' must be a mapping");
    }

    private YamlSequenceNode Sequence(YamlNode node, string key)
    {
        CheckTag(node);
        return node as YamlSequenceNode ?? throw Fail(node, $"'{key}' must be a list");
    }

    private YamlSequenceNode NonEmptySequence(YamlNode node, string key)
    {
        var sequence = Sequence(node, key);
        if (sequence.Children.Count == 0)
        {
            throw Fail(node, $"'{key}' must not be an empty list");
        }

        return sequence;
    }

    private YamlScalarNode Scalar(YamlNode node, string key, string expected)
    {
        CheckTag(node);
        return node as YamlScalarNode ?? throw Fail(node, $"'{key}' must be {expected}");
    }

    private string ReadString(YamlNode node, string key)
    {
        var scalar = Scalar(node, key, "a string");
        var value = scalar.Value;
        if (string.IsNullOrEmpty(value))
        {
            throw Fail(node, $"'{key}' must not be empty");
        }

        // Unquoted 1, 1.5, true, yes, ~ and the like are numbers, booleans or null to YAML (and to the schema), not text.
        if (scalar.Style == ScalarStyle.Plain && PolicyText.ResolvesAsNonString(value))
        {
            throw Fail(node, $"'{key}' must be a string; put quotes around the value to use it as text");
        }

        return value;
    }

    private List<string> ReadStringList(YamlNode node, string key)
    {
        var sequence = NonEmptySequence(node, key);
        var items = new List<string>(sequence.Children.Count);
        foreach (var item in sequence.Children)
        {
            items.Add(ReadString(item, key));
        }

        return items;
    }

    private List<string> ReadStringOrList(YamlNode node, string key)
    {
        CheckTag(node);
        if (node is YamlScalarNode)
        {
            return [ReadString(node, key)];
        }

        if (node is YamlSequenceNode)
        {
            return ReadStringList(node, key);
        }

        throw Fail(node, $"'{key}' must be a string or a list of strings");
    }

    private bool ReadBool(YamlNode node, string key)
    {
        var scalar = Scalar(node, key, "true or false");
        if (scalar.Style == ScalarStyle.Plain)
        {
            switch (scalar.Value)
            {
                case "true" or "True" or "TRUE":
                    return true;
                case "false" or "False" or "FALSE":
                    return false;
            }
        }

        throw Fail(node, $"'{key}' must be true or false");
    }

    private int ReadWholeNumber(YamlNode node, string key)
    {
        var scalar = Scalar(node, key, "a whole number");
        if (scalar.Style != ScalarStyle.Plain
            || !int.TryParse(scalar.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value))
        {
            throw Fail(node, $"'{key}' must be a whole number");
        }

        return value;
    }

    private int ReadPositiveNumber(YamlNode node, string key)
    {
        var value = ReadWholeNumber(node, key);
        if (value < 1)
        {
            throw Fail(node, $"'{key}' must be at least 1");
        }

        return value;
    }

    private void CheckTag(YamlNode node)
    {
        if (!node.Tag.IsEmpty)
        {
            throw Fail(node, "YAML tags (values starting with '!') are not supported");
        }
    }

    private static int ToLine(long line) => line > int.MaxValue ? int.MaxValue : (int)line;

    private PolicyLoadException Fail(YamlNode? node, string problem)
    {
        int? line = node is null ? null : ToLine(node.Start.Line);
        return new PolicyLoadException(_filePath, line, problem);
    }
}
