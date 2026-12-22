using System.Globalization;
using System.Security.Cryptography;
using Gravenward.Core.Policy;

namespace Gravenward.Core.Tests.Policy;

public sealed class PolicyLoaderTests : IDisposable
{
    // The CA file the sample policy refers to; tests swap in a generated test CA.
    private const string _sampleCaPath = "/etc/gravenward/ca/legacy-permits.pem";

    private static readonly byte[] _notUtf8 = [0x76, 0x3A, 0x20, 0xFF, 0xFE];
    private static readonly PolicyLoadOptions _withoutCaFiles = new() { CheckUpstreamCaFiles = false };

    // A small valid policy. The broken-file cases below are this file with one change each.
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
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """;

    private readonly TempFolder _folder = new();

    public PolicyLoaderTests()
    {
        var caPath = _folder.WriteTestCaPem("test-ca.pem");
        _folder.WriteFile("not-a-cert.pem", "this file holds no certificate\n");
        _folder.WriteFile("broken-cert.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");

        // A good certificate, then a block that never ends: the broken block fails the file.
        _folder.WriteFile("ca-then-incomplete.pem", File.ReadAllText(caPath) + "\n-----BEGIN CERTIFICATE-----\nAAAA\n");
    }

    // Each case: file, a phrase the problem must contain, expected line. "{tmp}" is the test's temp folder.
    public static TheoryData<string, string, int?> BrokenFiles => new()
    {
        { "", "the file is empty", null },
        { "# nothing here\n", "the file contains no YAML document", null },
        // Unknown escape in a quoted string.
        {
            """
            version: 1
            routes:
              - id: "bad\q"
            """,
            "invalid YAML",
            3
        },
        {
            """
            version: 1
            version: 1
            routes: []
            """,
            "duplicate key 'version'",
            2
        },
        {
            """
            version: 1
            colour: blue
            routes: []
            """,
            "unknown key 'colour'",
            2
        },
        {
            """
            - version
            - routes
            """,
            "top level must be a mapping",
            1
        },
        {
            """
            version: 1
            """,
            "missing required key 'routes'",
            1
        },
        {
            """
            version: 2
            routes: []
            """,
            "version must be 1",
            1
        },
        {
            """
            version: "1"
            routes: []
            """,
            "'version' must be a whole number",
            1
        },
        {
            """
            version: 1
            routes: []
            ---
            version: 1
            """,
            "exactly one YAML document",
            4
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
                claims: { subject: sub, tenant: tid }
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "unknown key 'tenant' in claims",
            6
        },
        // Rule ID equal to a route ID (one namespace).
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: api
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "duplicate ID 'api'",
            13
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read.me
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "may only use letters, numbers",
            13
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    require: { scopes: [api.read] }
            """,
            "needs at least one of methods, path or soap_operation",
            13
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
            """,
            "needs require or public: true",
            13
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
                    public: true
            """,
            "cannot combine public and require",
            17
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: deny
                    methods: [GET]
                    public: true
            """,
            "not allowed on deny rule",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    public: yes
            """,
            "'public' must be true or false",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: {}
            """,
            "require must list at least one condition",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    soap_operation: [GetPermit]
                    require: { scopes: [api.read] }
            """,
            "only allowed on routes with protocol: soap",
            15
        },
        // require.issuer takes an issuer name, not a URL.
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { issuer: "https://idp.example.test/realm" }
            """,
            "is not an issuer name defined in this file",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    path: /api/**/items
                    require: { scopes: [api.read] }
            """,
            "'**' is only allowed as the last segment",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    path: /api/item*
                    require: { scopes: [api.read] }
            """,
            "must be whole segments",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET, FETCH]
                    require: { scopes: [api.read] }
            """,
            "unknown method 'FETCH'",
            15
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                upstream_ca_file: '{tmp}/test-ca.pem'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "only allowed when upstream starts with https://",
            11
        },
        {
            """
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
                upstream_ca_file: '{tmp}/missing.pem'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "was not found",
            11
        },
        {
            """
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
                upstream_ca_file: '{tmp}/not-a-cert.pem'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "does not contain a valid PEM certificate",
            11
        },
        {
            """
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
                upstream_ca_file: '{tmp}/broken-cert.pem'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "has a PEM block that is incomplete or does not parse",
            11
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: "api.example.test:8443"
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "must not include a port",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: "*.example.test"
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "must not contain a wildcard",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: https://api.example.test
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "must not include a scheme",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api/../admin
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'.' or '..' segments",
            9
        },
        // Same host (any case) and same path_prefix (trailing slash and case ignored).
        {
            """
            version: 1
            routes:
              - id: one
                match:
                  host: api.example.test
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read-one
                    effect: allow
                    methods: [GET]
                    public: true
              - id: two
                match:
                  host: API.Example.Test
                  path_prefix: /API/
                upstream: http://other:8080
                protocol: http
                rules:
                  - id: read-two
                    effect: allow
                    methods: [GET]
                    public: true
            """,
            "route 'two' has the same host and path_prefix as route 'one'",
            17
        },
        {
            """
            version: 1
            routes:
              - id: one
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read-one
                    effect: allow
                    methods: [GET]
                    public: true
              - id: two
                match:
                  path_prefix: /API/
                upstream: http://other:8080
                protocol: http
                rules:
                  - id: read-two
                    effect: allow
                    methods: [GET]
                    public: true
            """,
            "same host and path_prefix",
            15
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://gw-user:s3cret@backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'upstream' must not contain user info",
            10
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm?tenant=county
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'authority' must not contain a query string",
            4
        },
        // Unquoted number where a string is expected.
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { client: 12345 }
            """,
            "'client' must be a string",
            16
        },
        // A directory: Linux reports it as access denied.
        {
            """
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
                upstream_ca_file: '{tmp}'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "cannot be read",
            11
        },
        {
            """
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
                upstream_ca_file: '{tmp}/ca-then-incomplete.pem'
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "has a PEM block that is incomplete or does not parse",
            11
        },
        {
            """
            version: 1
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read-one
                    effect: allow
                    methods: [GET]
                    public: true
              - id: api
                match:
                  path_prefix: /other
                upstream: http://other:8080
                protocol: http
                rules:
                  - id: read-two
                    effect: allow
                    methods: [GET]
                    public: true
            """,
            "duplicate ID 'api'",
            13
        },
        {
            """
            version: 1
            routes:
              - id: one
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    public: true
              - id: two
                match:
                  path_prefix: /other
                upstream: http://other:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    public: true
            """,
            "duplicate ID 'read'",
            19
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
              - name: idp
                authority: https://other.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "duplicate issuer name 'idp'",
            6
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    note: hello
                    require: { scopes: [api.read] }
            """,
            "unknown key 'note' in a rule",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read], tenant: county }
            """,
            "unknown key 'tenant' in require",
            16
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: GET
                    require: { scopes: [api.read] }
            """,
            "'methods' must be a list",
            15
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules: []
            """,
            "'rules' must list at least one rule",
            12
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: ftp
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'protocol' must be soap or http",
            11
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: permit
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'effect' must be allow or deny",
            14
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: []
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'audiences' must not be an empty list",
            5
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                timeout_seconds: 0
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'timeout_seconds' must be at least 1",
            12
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
                claims: { roles: [] }
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'roles' must not be an empty list",
            6
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: soap
                rules:
                  - id: read
                    effect: allow
                    soap_operation: [1GetPermit]
                    require: { scopes: [api.read] }
            """,
            "'1GetPermit' is not a valid SOAP operation name",
            15
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: "api example.test"
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'host' must not contain spaces",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: "[::1]"
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "IPv6 addresses are not supported in match.host",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  host: api.example.test.
                  path_prefix: /api
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'host' must not end with a dot",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api/*
                upstream: http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "'path_prefix' must not contain '*'",
            9
        },
        {
            """
            version: 1
            issuers:
              - name: idp
                authority: https://idp.example.test/realm
                audiences: [gateway]
            routes:
              - id: api
                match:
                  path_prefix: /api
                upstream: !foo http://backend:8080
                protocol: http
                rules:
                  - id: read
                    effect: allow
                    methods: [GET]
                    require: { scopes: [api.read] }
            """,
            "YAML tags",
            10
        },
        // Error at the very first byte is line 1.
        {
            """
            @version: 1
            routes: []
            """,
            "invalid YAML",
            1
        },
    };

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        _folder.Dispose();
    }

    [Fact]
    public void SamplePolicyLoads()
    {
        var sample = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "example.yaml"));
        Assert.Contains(_sampleCaPath, sample, StringComparison.Ordinal);
        var caPath = _folder.WriteTestCaPem("legacy-permits.pem");
        var path = _folder.WriteFile("example.yaml", sample.Replace(_sampleCaPath, caPath, StringComparison.Ordinal));

        var policy = PolicyLoader.Load(path);

        Assert.Equal(path, policy.FilePath);
        Assert.Matches("^[0-9a-f]{64}$", policy.Sha256);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path))), policy.Sha256);

        Assert.Equal(2, policy.Issuers.Count);
        var entra = policy.Issuers[0];
        Assert.Equal("entra", entra.Name);
        Assert.Same(ClaimMapping.Defaults, entra.Claims);
        var keycloak = policy.Issuers[1];
        Assert.Equal("keycloak", keycloak.Name);
        Assert.Equal(new Uri("https://keycloak.example.local/realms/county"), keycloak.Authority);
        Assert.Equal("permits-gateway", Assert.Single(keycloak.Audiences));
        Assert.Equal("sub", Join(keycloak.Claims.Subject));
        Assert.Equal("azp,appid,client_id", Join(keycloak.Claims.Client));
        Assert.Equal("roles", Join(keycloak.Claims.Roles));
        Assert.Equal("scp,scope", Join(keycloak.Claims.Scopes));

        Assert.Equal(2, policy.Routes.Count);
        var permits = policy.Routes[0];
        Assert.Equal("permits-soap", permits.Id);
        Assert.Equal("permits.example.local", permits.Host);
        Assert.Equal("/PermitService.asmx", permits.PathPrefix);
        Assert.Equal(new Uri("https://legacy-permits.internal:8443"), permits.Upstream);
        Assert.Equal(caPath, permits.UpstreamCaFile);
        Assert.Equal(RouteProtocol.Soap, permits.Protocol);
        Assert.Equal(5, permits.Rules.Count);
        Assert.Equal("portal-submit,vendor-read,staff-delete,no-delete-for-apps,integration-read", Join(permits.Rules.Select(r => r.Id)));
        Assert.Equal("entra", permits.Rules[2].Requirement?.Issuer);
        Assert.Equal(RuleEffect.Deny, permits.Rules[3].Effect);

        var integration = permits.Rules[4];
        Assert.Equal(RuleEffect.Allow, integration.Effect);
        Assert.Null(integration.Methods);
        Assert.NotNull(integration.SoapOperations);
        Assert.Equal("GetPermit", Assert.Single(integration.SoapOperations));
        Assert.NotNull(integration.Requirement);
        Assert.NotNull(integration.Requirement.Clients);
        Assert.Equal("permits-sync-app", Assert.Single(integration.Requirement.Clients));
        Assert.Null(integration.Requirement.Roles);

        var records = policy.Routes[1];
        Assert.Equal("records-rest", records.Id);
        Assert.Null(records.Host);
        Assert.Equal(RouteProtocol.Http, records.Protocol);
        Assert.Null(records.UpstreamCaFile);
        Assert.Equal(30, records.TimeoutSeconds);
        Assert.Equal(10, records.MaxBodyMb);
        Assert.Equal(10L * 1024 * 1024, records.MaxBodyBytes);
        Assert.False(records.ForwardToken);
        Assert.False(records.CaseSensitivePaths);
        Assert.False(records.AllowTildeDigit);
        var health = records.Rules[0];
        Assert.True(health.IsPublic);
        Assert.Null(health.Requirement);
        Assert.NotNull(health.Methods);
        Assert.Equal("GET", Assert.Single(health.Methods));
        Assert.Equal("/api/records/**", records.Rules[1].Path);
    }

    [Fact]
    public void ValidPolicyLoads()
    {
        var policy = PolicyLoader.Load(_folder.WriteFile("policy.yaml", _validPolicy));

        var route = Assert.Single(policy.Routes);
        Assert.Equal("/api", route.PathPrefix);
        var rule = Assert.Single(route.Rules);
        Assert.Equal("read", rule.Id);
        Assert.False(rule.IsPublic);
        Assert.NotNull(rule.Requirement);
        Assert.NotNull(rule.Requirement.Scopes);
        Assert.Equal("api.read", Assert.Single(rule.Requirement.Scopes));
    }

    [Fact]
    public void IssuerWithoutClaimsGetsTheIdn6Defaults()
    {
        var policy = PolicyLoader.Load(_folder.WriteFile("policy.yaml", _validPolicy));

        var claims = Assert.Single(policy.Issuers).Claims;
        Assert.Equal("sub", Join(claims.Subject));
        Assert.Equal("azp,appid,client_id", Join(claims.Client));
        Assert.Equal("roles", Join(claims.Roles));
        Assert.Equal("scp,scope", Join(claims.Scopes));
    }

    [Fact]
    public void SingleClaimNameBecomesAOneItemList()
    {
        var yaml = _validPolicy.Replace(
            "    audiences: [gateway]",
            "    audiences: [gateway]\n    claims: { subject: oid, roles: [groups, roles] }",
            StringComparison.Ordinal);

        var policy = PolicyLoader.Load(_folder.WriteFile("policy.yaml", yaml));

        var claims = Assert.Single(policy.Issuers).Claims;
        Assert.Equal("oid", Assert.Single(claims.Subject));
        Assert.Equal("groups,roles", Join(claims.Roles));

        // Keys left out keep their defaults.
        Assert.Equal("azp,appid,client_id", Join(claims.Client));
        Assert.Equal("scp,scope", Join(claims.Scopes));
    }

    [Fact]
    public void RequireClientListLoadsEveryClient()
    {
        // A quoted number is text, so it is a valid client ID.
        var yaml = _validPolicy.Replace(
            "require: { scopes: [api.read] }",
            "require: { client: [permits-sync-app, \"12345\"] }",
            StringComparison.Ordinal);

        var policy = PolicyLoader.Load(_folder.WriteFile("policy.yaml", yaml));

        var requirement = Assert.Single(Assert.Single(policy.Routes).Rules).Requirement;
        Assert.NotNull(requirement);
        Assert.NotNull(requirement.Clients);
        Assert.Equal(2, requirement.Clients.Count);
        Assert.Equal("permits-sync-app,12345", Join(requirement.Clients));
        Assert.Null(requirement.Scopes);
    }

    [Fact]
    public void UrlProblemDoesNotEchoTheUrl()
    {
        // OPS-4: the problem must not repeat a password from the URL.
        var yaml = _validPolicy.Replace(
            "upstream: http://backend:8080",
            "upstream: http://gw-user:s3cret@backend:8080",
            StringComparison.Ordinal);
        var path = _folder.WriteFile("policy.yaml", yaml);

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path));

        Assert.Contains("must not contain user info", error.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("gw-user", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void RouteSettingsAndSharedPrefixesLoad()
    {
        // The same path_prefix is fine on different hosts, with and without a host (section 6.3 groups),
        // and in a different case when both routes match case-sensitively.
        const string yaml = """
            version: 1
            routes:
              - id: a
                match: { host: a.example.test, path_prefix: /api }
                upstream: http://a:8080
                protocol: http
                rules: [{ id: a-read, effect: allow, methods: [get, Post], public: true }]
              - id: b
                match: { host: b.example.test, path_prefix: /api }
                upstream: http://b:8080
                protocol: http
                rules: [{ id: b-read, effect: allow, methods: [GET], public: true }]
              - id: c
                match: { path_prefix: /api }
                upstream: http://c:8080
                protocol: http
                rules: [{ id: c-read, effect: allow, methods: [GET], public: true }]
              - id: d
                match: { host: a.example.test, path_prefix: /Docs }
                upstream: http://d:8080
                protocol: http
                case_sensitive_paths: true
                allow_tilde_digit: true
                forward_token: true
                timeout_seconds: 5
                max_body_mb: 2
                rules: [{ id: d-read, effect: allow, methods: [GET], public: true }]
              - id: e
                match: { host: A.Example.Test, path_prefix: /docs }
                upstream: http://e:8080
                protocol: http
                case_sensitive_paths: true
                rules: [{ id: e-read, effect: allow, methods: [GET], public: true }]
            """;

        var policy = PolicyLoader.Load(_folder.WriteFile("policy.yaml", yaml));

        Assert.Empty(policy.Issuers);
        Assert.Equal(5, policy.Routes.Count);
        Assert.Null(policy.Routes[2].Host);
        Assert.Equal("a.example.test", policy.Routes[4].Host);

        var methods = policy.Routes[0].Rules[0].Methods;
        Assert.NotNull(methods);
        Assert.Equal(2, methods.Count);
        Assert.Contains("GET", methods);
        Assert.Contains("POST", methods);

        var d = policy.Routes[3];
        Assert.True(d.CaseSensitivePaths);
        Assert.True(d.AllowTildeDigit);
        Assert.True(d.ForwardToken);
        Assert.Equal(5, d.TimeoutSeconds);
        Assert.Equal(2, d.MaxBodyMb);
        Assert.Equal(2L * 1024 * 1024, d.MaxBodyBytes);
    }

    [Theory]
    [MemberData(nameof(BrokenFiles))]
    public void BrokenFileStopsLoading(string yaml, string expectedProblem, int? expectedLine)
    {
        var path = _folder.WriteFile("policy.yaml", yaml.Replace("{tmp}", _folder.Root, StringComparison.Ordinal));

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path));

        Assert.Equal(path, error.FilePath);
        Assert.Contains(expectedProblem, error.Problem, StringComparison.Ordinal);
        Assert.Equal(expectedLine, error.Line);
        Assert.Equal(ExpectedMessage(path, expectedLine, error.Problem), error.Message);
    }

    [Fact]
    public void MissingPolicyFileIsReported()
    {
        var path = Path.Combine(_folder.Root, "no-such-policy.yaml");

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path));

        Assert.Equal(path, error.FilePath);
        Assert.Null(error.Line);
        Assert.Equal("file not found", error.Problem);
        Assert.Equal($"{path}: file not found", error.Message);
    }

    [Fact]
    public void FileThatIsNotUtf8IsReported()
    {
        var path = Path.Combine(_folder.Root, "policy.yaml");
        File.WriteAllBytes(path, _notUtf8);

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path));

        Assert.Equal(path, error.FilePath);
        Assert.Null(error.Line);
        Assert.Contains("not valid UTF-8", error.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void ParseUsesTheDisplayPath()
    {
        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Parse("version: 2\nroutes: []\n", "inline.yaml"));

        Assert.Equal("inline.yaml", error.FilePath);
        Assert.Equal(1, error.Line);
        Assert.Equal("inline.yaml:1: version must be 1", error.Message);
    }

    // POL-10: `gravenward policy test` skips only the check that each upstream_ca_file exists and parses.
    [Theory]
    [InlineData("missing.pem")]
    [InlineData("not-a-cert.pem")]
    [InlineData("broken-cert.pem")]
    public void CaFileIsNotOpenedWhenTheCheckIsOff(string caFile)
    {
        var caPath = Path.Combine(_folder.Root, caFile);
        var path = _folder.WriteFile("policy.yaml", CaPolicy("https://backend:8443", caPath));

        var policy = PolicyLoader.Load(path, _withoutCaFiles);

        Assert.Equal(caPath, Assert.Single(policy.Routes).UpstreamCaFile);
        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path, PolicyLoadOptions.Default));
        Assert.Equal(11, error.Line);
        Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path));
    }

    [Fact]
    public void ValidCaFileLoadsEitherWay()
    {
        var caPath = Path.Combine(_folder.Root, "test-ca.pem");
        var path = _folder.WriteFile("policy.yaml", CaPolicy("https://backend:8443", caPath));

        Assert.Equal(caPath, Assert.Single(PolicyLoader.Load(path, _withoutCaFiles).Routes).UpstreamCaFile);
        Assert.Equal(caPath, Assert.Single(PolicyLoader.Load(path, PolicyLoadOptions.Default).Routes).UpstreamCaFile);
    }

    [Fact]
    public void HttpsOnlyRuleHoldsWhenTheCaCheckIsOff()
    {
        var path = _folder.WriteFile("policy.yaml", CaPolicy("http://backend:8080", Path.Combine(_folder.Root, "missing.pem")));

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path, _withoutCaFiles));

        Assert.Contains("only allowed when upstream starts with https://", error.Problem, StringComparison.Ordinal);
        Assert.Equal(11, error.Line);
    }

    [Fact]
    public void EmptyCaFileIsAnErrorWhenTheCaCheckIsOff()
    {
        var path = _folder.WriteFile("policy.yaml", CaPolicy("https://backend:8443", string.Empty));

        var error = Assert.Throws<PolicyLoadException>(() => PolicyLoader.Load(path, _withoutCaFiles));

        Assert.Equal("'upstream_ca_file' must not be empty", error.Problem);
        Assert.Equal(11, error.Line);
    }

    // The sample names /etc/gravenward/ca/legacy-permits.pem, which only a deployed gateway has.
    [Fact]
    public void SamplePolicyLoadsWithoutItsCaFile()
    {
        var policy = PolicyLoader.Load(Path.Combine(AppContext.BaseDirectory, "TestData", "example.yaml"), _withoutCaFiles);

        Assert.Equal(_sampleCaPath, policy.Routes[0].UpstreamCaFile);
        Assert.Equal(2, policy.Routes.Count);
    }

    [Fact]
    public void DefaultOptionsCheckCaFiles()
    {
        Assert.True(PolicyLoadOptions.Default.CheckUpstreamCaFiles);
        Assert.True(new PolicyLoadOptions().CheckUpstreamCaFiles);
    }

    private static string CaPolicy(string upstream, string caFile) => $$"""
        version: 1
        issuers:
          - name: idp
            authority: https://idp.example.test/realm
            audiences: [gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: {{upstream}}
            upstream_ca_file: '{{caFile}}'
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """;

    private static string Join(IEnumerable<string> values) => string.Join(',', values);

    private static string ExpectedMessage(string path, int? line, string problem) =>
        line is { } value
            ? string.Create(CultureInfo.InvariantCulture, $"{path}:{value}: {problem}")
            : $"{path}: {problem}";
}
