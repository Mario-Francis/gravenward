using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

// Section 6.3 step 1. Every route has a public GET rule, so the chosen route shows in the decision without a token.
public sealed class RouteSelectionTests
{
    private const string _policy = """
        version: 1
        routes:
          - id: host-api
            match:
              host: api.example.test
              path_prefix: /api
            upstream: http://host-api:8080
            protocol: http
            rules:
              - id: host-api-get
                effect: allow
                methods: [GET]
                public: true
          - id: host-api-records
            match:
              host: api.example.test
              path_prefix: /api/records
            upstream: http://host-api-records:8080
            protocol: http
            rules:
              - id: host-api-records-get
                effect: allow
                methods: [GET]
                public: true
          - id: host-only
            match:
              host: api.example.test
              path_prefix: /hostonly
            upstream: http://host-only:8080
            protocol: http
            rules:
              - id: host-only-get
                effect: allow
                methods: [GET]
                public: true
          - id: any-api
            match:
              path_prefix: /api
            upstream: http://any-api:8080
            protocol: http
            rules:
              - id: any-api-get
                effect: allow
                methods: [GET]
                public: true
          - id: any-api-records
            match:
              path_prefix: /api/records/
            upstream: http://any-api-records:8080
            protocol: http
            rules:
              - id: any-api-records-get
                effect: allow
                methods: [GET]
                public: true
          - id: any-other
            match:
              path_prefix: /other
            upstream: http://any-other:8080
            protocol: http
            rules:
              - id: any-other-get
                effect: allow
                methods: [GET]
                public: true
          - id: strict
            match:
              path_prefix: /Strict
            upstream: http://strict:8080
            protocol: http
            case_sensitive_paths: true
            rules:
              - id: strict-get
                effect: allow
                methods: [GET]
                public: true
        """;

    // Each row: Host header, path, expected route ID.
    [Theory]
    [InlineData("api.example.test", "/api/x", "host-api")]
    [InlineData("api.example.test:8443", "/api/x", "host-api")]
    [InlineData("API.Example.TEST", "/api/x", "host-api")]
    [InlineData("API.EXAMPLE.TEST:80", "/api/x", "host-api")]
    [InlineData("api.example.test", "/api/records", "host-api-records")]
    [InlineData("api.example.test", "/api/records/1", "host-api-records")]
    [InlineData("api.example.test", "/api/recordsX", "host-api")]
    [InlineData("api.example.test", "/other/1", "any-other")]
    [InlineData("api.example.test", "/hostonly/1", "host-only")]
    [InlineData("other.example.test", "/api/x", "any-api")]
    [InlineData("other.example.test", "/api/records/1", "any-api-records")]
    [InlineData("other.example.test", "/api/records", "any-api-records")]
    [InlineData("other.example.test", "/API/Records/1", "any-api-records")]
    [InlineData("api.example.test.", "/api/x", "host-api")]
    [InlineData("API.Example.Test.:443", "/api/x", "host-api")]
    [InlineData("api.example.test.:443", "/api/records/1", "host-api-records")]
    [InlineData("10.0.0.5:8080", "/api/x", "any-api")]
    [InlineData("[::1]:8080", "/api/x", "any-api")]
    [InlineData("[::1]", "/api/x", "any-api")]
    [InlineData("other.example.test", "/Strict/1", "strict")]
    public async Task PicksTheRoute(string host, string path, string expectedRouteId)
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("GET", path, host), authenticator);

        AssertAllowed(expectedRouteId + "-get", decision);
        Assert.Equal(expectedRouteId, decision.Route?.Id);
        Assert.Equal(0, authenticator.Calls);
    }

    [Theory]
    [InlineData("other.example.test", "/nothing")]
    [InlineData("other.example.test", "/hostonly/1")]
    [InlineData("api.example.test", "/nothing")]
    [InlineData("other.example.test", "/strict/1")]
    [InlineData("other.example.test", "/apix")]
    [InlineData("other.example.test", "/")]
    public async Task NoRouteIs404(string host, string path)
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("GET", path, host), authenticator);

        AssertDenied("no_route", 404, decision);
        Assert.Null(decision.Route);
        Assert.Null(decision.Rule);
        Assert.Null(decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a..b")]
    [InlineData(".")]
    [InlineData(":8080")]
    [InlineData("api.example.test..")]
    [InlineData(".api.example.test")]
    [InlineData("api.example.test:abc")]
    [InlineData("api.example.test:1:2")]
    [InlineData("api_x.example.test")]
    [InlineData("api example.test")]
    [InlineData("fe80::1")]
    [InlineData("[::1")]
    [InlineData("[not-an-ip]")]
    [InlineData("[10.0.0.1]")]
    [InlineData("[::1]x")]
    public async Task InvalidHostIs400(string host)
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/x", host), authenticator);

        AssertDenied("invalid_host", 400, decision);
        Assert.Null(decision.Route);
        Assert.Null(decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Theory]
    [InlineData("/api/records", "records")]
    [InlineData("/api/records/", "records")]
    [InlineData("/api/records/1", "records")]
    [InlineData("/api/recordsX", "")]
    [InlineData("/api/record", "")]
    public async Task PrefixEndsAtASegmentBoundary(string path, string expectedRouteId)
    {
        const string policy = """
            version: 1
            routes:
              - id: records
                match:
                  path_prefix: /api/records
                upstream: http://records:8080
                protocol: http
                rules:
                  - id: records-get
                    effect: allow
                    methods: [GET]
                    public: true
            """;

        var decision = await DecideAsync(Engine(policy), Http("GET", path), FakeAuthenticator.Failing("missing_token"));

        if (expectedRouteId.Length == 0)
        {
            AssertDenied("no_route", 404, decision);
        }
        else
        {
            AssertAllowed("records-get", decision);
            Assert.Equal(expectedRouteId, decision.Route?.Id);
        }
    }

    [Fact]
    public async Task HostRouteBeatsALongerHostlessRoute()
    {
        const string policy = """
            version: 1
            routes:
              - id: host-api
                match:
                  host: api.example.test
                  path_prefix: /api
                upstream: http://host-api:8080
                protocol: http
                rules:
                  - id: host-api-get
                    effect: allow
                    methods: [GET]
                    public: true
              - id: any-records
                match:
                  path_prefix: /api/records
                upstream: http://any-records:8080
                protocol: http
                rules:
                  - id: any-records-get
                    effect: allow
                    methods: [GET]
                    public: true
            """;

        var decision = await DecideAsync(Engine(policy), Http("GET", "/api/records/1", "api.example.test"), FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("host-api-get", decision);
        Assert.Equal("host-api", decision.Route?.Id);
    }
}
