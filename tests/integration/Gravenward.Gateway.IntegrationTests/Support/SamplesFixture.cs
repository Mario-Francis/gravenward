using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// Both samples over plain HTTP, and a gateway in front of them with <see cref="Policy"/>. One per test class; the tests
/// only read from it.
/// </summary>
public sealed class SamplesFixture : IAsyncLifetime
{
    public const string RecordsHost = "records.example.test";

    private LegacyRecordsServer? _records;
    private LegacyPermitsServer? _permits;
    private GatewayServer? _gateway;

    internal TestIdentity Identity { get; } = new();

    internal LegacyRecordsServer Records => _records ?? throw new InvalidOperationException("Not started.");

    internal LegacyPermitsServer Permits => _permits ?? throw new InvalidOperationException("Not started.");

    internal GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    internal static string Policy(Uri records, Uri permits) =>
        $$"""
        version: 1
        {{TestIdentity.IssuersYaml}}
        routes:
          - id: records
            match:
              host: {{RecordsHost}}
              path_prefix: /api/records
            upstream: {{records}}
            protocol: http
            rules:
              - id: records-health
                effect: allow
                methods: [GET]
                path: /api/records/health
                public: true
              - id: public-echo
                effect: allow
                path: /api/records/echo/public
                public: true
              - id: preflight
                effect: allow
                methods: [OPTIONS]
                path: /api/records/echo/preflight
                public: true
              - id: locked
                effect: deny
                path: /api/records/echo/locked
              - id: records-read
                effect: allow
                path: /api/records/**
                require: { scopes: [records.read] }
          - id: records-token
            match:
              host: {{RecordsHost}}
              path_prefix: /api/records/echo/token
            upstream: {{records}}
            protocol: http
            forward_token: true
            rules:
              - id: token-public
                effect: allow
                path: /api/records/echo/token/public
                public: true
              - id: token-read
                effect: allow
                path: /api/records/echo/token/**
                require: { scopes: [records.read] }
          - id: records-soap
            match:
              host: {{RecordsHost}}
              path_prefix: /api/records/echo/soap
            upstream: {{records}}
            protocol: soap
            max_body_mb: 1
            rules:
              - id: soap-read
                effect: allow
                soap_operation: [GetPermit]
                require: { scopes: [records.read] }
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: {{permits}}
            protocol: soap
            rules:
              - id: permits-read
                effect: allow
                soap_operation: [GetPermit]
                require: { scopes: [permits.read] }
        """;

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _permits = await LegacyPermitsServer.StartAsync(certificates: null, cancellationToken);
        _gateway = await GatewayServer.StartAsync(Policy(_records.Address, _permits.HttpAddress), Identity, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync();
        }

        if (_permits is not null)
        {
            await _permits.DisposeAsync();
        }

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        Identity.Dispose();
        GC.SuppressFinalize(this);
    }
}
