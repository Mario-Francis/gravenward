using System.Globalization;
using System.Text.Json;

namespace Gravenward.Core.Tests.Schema;

// Checks schema/policy.v1.json against the key lists in the T03 spec (docs/requirements.md section 6),
// and that the published sample policy is copied into the test output.
public sealed class PolicySchemaTests
{
    private static readonly string _schemaPath = Path.Combine(AppContext.BaseDirectory, "TestData", "policy.v1.json");
    private static readonly string _samplePath = Path.Combine(AppContext.BaseDirectory, "TestData", "example.yaml");

    private static readonly string[] _topLevelKeys = ["version", "issuers", "routes"];
    private static readonly string[] _issuerKeys = ["name", "authority", "audiences", "claims"];
    private static readonly string[] _claimsKeys = ["subject", "client", "roles", "scopes"];
    private static readonly string[] _routeKeys =
    [
        "id",
        "match",
        "upstream",
        "upstream_ca_file",
        "protocol",
        "timeout_seconds",
        "max_body_mb",
        "forward_token",
        "case_sensitive_paths",
        "allow_tilde_digit",
        "rules",
    ];
    private static readonly string[] _matchKeys = ["host", "path_prefix"];
    private static readonly string[] _ruleKeys = ["id", "effect", "methods", "path", "soap_operation", "public", "require"];
    private static readonly string[] _requireKeys = ["roles", "scopes", "client", "issuer"];

    private static readonly string[] _topLevelRequired = ["version", "routes"];
    private static readonly string[] _issuerRequired = ["name", "authority", "audiences"];
    private static readonly string[] _routeRequired = ["id", "match", "upstream", "protocol", "rules"];
    private static readonly string[] _matchRequired = ["path_prefix"];
    private static readonly string[] _ruleRequired = ["id", "effect"];

    // OPS-4: no secrets in the policy file, so no field name may suggest one.
    private static readonly string[] _secretWords =
    [
        "secret",
        "password",
        "passwd",
        "token",
        "apikey",
        "api_key",
        "private_key",
        "credential",
        "client_secret",
    ];

    // forward_token is a boolean flag (RTE-4) that holds no token, so it is allowed despite containing "token".
    private static readonly HashSet<string> _allowedNames = new(StringComparer.Ordinal) { "forward_token" };

    [Fact]
    public void SchemaParsesAndDeclaresDraft202012()
    {
        using var schema = LoadSchema();

        var root = schema.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal("https://json-schema.org/draft/2020-12/schema", root.GetProperty("$schema").GetString());
    }

    [Fact]
    public void EveryObjectSchemaDisallowsAdditionalProperties()
    {
        using var schema = LoadSchema();

        var violations = new List<string>();
        CollectOpenObjectSchemas(schema.RootElement, "#", violations);

        Assert.Empty(violations);
    }

    [Fact]
    public void TopLevelPropertiesMatchSpec()
    {
        using var schema = LoadSchema();

        AssertSameNames(_topLevelKeys, PropertyNames(schema.RootElement));
        AssertSameNames(_topLevelRequired, RequiredNames(schema.RootElement));
    }

    [Fact]
    public void IssuerPropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var issuer = Definition(schema, "issuer");

        AssertSameNames(_issuerKeys, PropertyNames(issuer));
        AssertSameNames(_issuerRequired, RequiredNames(issuer));
    }

    [Fact]
    public void ClaimsPropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var claims = Definition(schema, "claims");

        AssertSameNames(_claimsKeys, PropertyNames(claims));
        Assert.Empty(RequiredNames(claims));
    }

    [Fact]
    public void RoutePropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var route = Definition(schema, "route");

        AssertSameNames(_routeKeys, PropertyNames(route));
        AssertSameNames(_routeRequired, RequiredNames(route));
    }

    [Fact]
    public void MatchPropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var match = Definition(schema, "match");

        AssertSameNames(_matchKeys, PropertyNames(match));
        AssertSameNames(_matchRequired, RequiredNames(match));
    }

    [Fact]
    public void RulePropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var rule = Definition(schema, "rule");

        AssertSameNames(_ruleKeys, PropertyNames(rule));
        AssertSameNames(_ruleRequired, RequiredNames(rule));
    }

    [Fact]
    public void RequirePropertiesMatchSpec()
    {
        using var schema = LoadSchema();
        var require = Definition(schema, "require");

        AssertSameNames(_requireKeys, PropertyNames(require));
        Assert.Empty(RequiredNames(require));
    }

    [Fact]
    public void NoPropertyNameSuggestsASecret()
    {
        using var schema = LoadSchema();

        var names = new List<string>();
        CollectPropertyNames(schema.RootElement, names);

        Assert.NotEmpty(names);
        var suspicious = names
            .Where(name => !_allowedNames.Contains(name))
            .Where(name => _secretWords.Any(word => name.Contains(word, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        Assert.Empty(suspicious);
    }

    [Fact]
    public void SamplePolicyExistsAndIsNotEmpty()
    {
        Assert.True(File.Exists(_samplePath), $"Missing {_samplePath}");
        Assert.False(string.IsNullOrWhiteSpace(File.ReadAllText(_samplePath)));
    }

    private static JsonDocument LoadSchema()
    {
        Assert.True(File.Exists(_schemaPath), $"Missing {_schemaPath}");
        return JsonDocument.Parse(File.ReadAllText(_schemaPath));
    }

    private static JsonElement Definition(JsonDocument schema, string name) =>
        schema.RootElement.GetProperty("$defs").GetProperty(name);

    private static List<string> PropertyNames(JsonElement objectSchema) =>
        objectSchema.GetProperty("properties").EnumerateObject().Select(property => property.Name).ToList();

    private static List<string> RequiredNames(JsonElement objectSchema) =>
        objectSchema.TryGetProperty("required", out var required)
            ? required.EnumerateArray().Select(item => item.GetString() ?? string.Empty).ToList()
            : [];

    private static void AssertSameNames(IEnumerable<string> expected, IEnumerable<string> actual) =>
        Assert.Equal(expected.Order(StringComparer.Ordinal), actual.Order(StringComparer.Ordinal));

    // Walks every subschema. A schema with "type": "object" must set "additionalProperties": false.
    // Subschemas without a type (for example the route's if/then) only add conditions and are skipped.
    private static void CollectOpenObjectSchemas(JsonElement element, string location, List<string> violations)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            if (element.TryGetProperty("type", out var type)
                && type.ValueKind == JsonValueKind.String
                && type.GetString() == "object"
                && !(element.TryGetProperty("additionalProperties", out var additional)
                    && additional.ValueKind == JsonValueKind.False))
            {
                violations.Add(location);
            }

            foreach (var property in element.EnumerateObject())
            {
                CollectOpenObjectSchemas(property.Value, location + "/" + property.Name, violations);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in element.EnumerateArray())
            {
                CollectOpenObjectSchemas(item, location + "/" + index.ToString(CultureInfo.InvariantCulture), violations);
                index++;
            }
        }
    }

    // Collects the keys of every "properties" map anywhere in the schema.
    private static void CollectPropertyNames(JsonElement element, List<string> names)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (property.NameEquals("properties") && property.Value.ValueKind == JsonValueKind.Object)
                {
                    names.AddRange(property.Value.EnumerateObject().Select(field => field.Name));
                }

                CollectPropertyNames(property.Value, names);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectPropertyNames(item, names);
            }
        }
    }
}
