using System.Net;
using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace Gravenward.Gateway.Tests.Auditing;

// T12: the gateway's writer takes its folder and rotation size (AUD-7) from the settings (section 8).
public sealed class AuditServicesTests : IDisposable
{
    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
        """,
        "test-policy.yaml");

    private readonly TempAuditFolder _audit = new();

    public void Dispose()
    {
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(250)]
    public async Task WriterRotatesAtTheConfiguredSize(int megabytes)
    {
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, 18080),
            new IPEndPoint(IPAddress.Loopback, 18081),
            [],
            _audit.Folder,
            megabytes);
        var services = new ServiceCollection();
        services.AddGravenwardAudit(_policy, settings);
        await using var provider = services.BuildServiceProvider();

        var writer = provider.GetRequiredService<AuditWriter>();

        Assert.Equal(megabytes * 1_048_576L, writer.RotateBytes);
        Assert.Equal(_audit.Folder, writer.Folder);

        // Built but not started: nothing in the folder is touched.
        Assert.Empty(Directory.EnumerateFileSystemEntries(_audit.Folder));
    }
}
