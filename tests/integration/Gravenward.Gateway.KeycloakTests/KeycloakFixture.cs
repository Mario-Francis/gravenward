using System.Globalization;
using System.Net;
using System.Text.Json;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;

namespace Gravenward.Gateway.KeycloakTests;

/// <summary>
/// One Keycloak container with the <c>county</c> realm of the Compose demo (deploy/compose/keycloak/county-realm.json),
/// shared by a test class. Every secret here is a demo-only value from that file.
/// </summary>
public sealed class KeycloakFixture : IAsyncLifetime
{
    public const string GatewayAudience = "permits-gateway";
    public const string SyncClientId = "permits-sync-app";
    public const string SyncClientSecret = "demo-only-permits-sync-app-secret";
    public const string PortalClientId = "permits-portal";
    public const string ToolClientId = "records-tool";
    public const string ToolClientSecret = "demo-only-records-tool-secret";
    public const string UserName = "demo-contractor";
    public const string UserPassword = "demo-only-contractor-password";
    public const string UserRole = "ContractorPortal";

    // The image of deploy/compose/compose.yaml, by tag and digest; move the two together.
    private const string _image = "docker.io/keycloak/keycloak:26.8.4"
        + "@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165";
    private const string _realm = "county";
    private const int _httpPort = 8080;
    private const string _realmFile = "county-realm.json";

    // Covers the image pull on a fresh runner as well as Keycloak's start and realm import.
    private static readonly TimeSpan _startTimeout = TimeSpan.FromMinutes(5);

    private readonly IContainer _container;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private Uri? _authority;

    public KeycloakFixture()
    {
        _container = new ContainerBuilder(_image)
            .WithCommand("start-dev", "--import-realm")
            .WithEnvironment("KC_BOOTSTRAP_ADMIN_USERNAME", "demo-admin")
            .WithEnvironment("KC_BOOTSTRAP_ADMIN_PASSWORD", "demo-only-admin-password")
            .WithResourceMapping(
                FilePath.Of(Path.Combine(AppContext.BaseDirectory, _realmFile)),
                DirectoryPath.Of("/opt/keycloak/data/import/"))
            .WithPortBinding(_httpPort, assignRandomHostPort: true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(
                request => request
                    .ForPort(_httpPort)
                    .ForPath($"/realms/{_realm}/.well-known/openid-configuration")
                    .ForStatusCode(HttpStatusCode.OK),
                wait => wait.WithTimeout(_startTimeout)))
            .Build();
    }

    /// <summary>
    /// The realm URL as reached from the tests. Discovery and the token endpoint are both read through it, so Keycloak gives
    /// the same <c>issuer</c> in discovery as <c>iss</c> in tokens (IDN-11).
    /// </summary>
    public Uri Authority => _authority ?? throw new InvalidOperationException("Keycloak has not started");

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(_startTimeout);
        await _container.StartAsync(timeout.Token);

        _authority = new Uri(string.Create(
            CultureInfo.InvariantCulture,
            $"http://{_container.Hostname}:{_container.GetMappedPublicPort(_httpPort)}/realms/{_realm}"));
    }

    public async ValueTask DisposeAsync()
    {
        _http.Dispose();
        await _container.DisposeAsync();
        GC.SuppressFinalize(this);
    }

    public Task<string> GetClientTokenAsync(string clientId, string clientSecret, CancellationToken cancellationToken) =>
        RequestTokenAsync(
            [("grant_type", "client_credentials"), ("client_id", clientId), ("client_secret", clientSecret)],
            cancellationToken);

    public Task<string> GetUserTokenAsync(CancellationToken cancellationToken) =>
        RequestTokenAsync(
            [
                ("grant_type", "password"),
                ("client_id", PortalClientId),
                ("username", UserName),
                ("password", UserPassword),
                ("scope", "openid"),
            ],
            cancellationToken);

    private async Task<string> RequestTokenAsync((string Name, string Value)[] fields, CancellationToken cancellationToken)
    {
        var endpoint = new Uri(Authority.AbsoluteUri + "/protocol/openid-connect/token");
        using var content = new FormUrlEncodedContent(fields.Select(field => new KeyValuePair<string?, string?>(field.Name, field.Value)));
        using var response = await _http.PostAsync(endpoint, content, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            // An error response holds Keycloak's error code and description, never a token.
            throw new InvalidOperationException(string.Create(
                CultureInfo.InvariantCulture,
                $"the token request failed with {(int)response.StatusCode}: {body}"));
        }

        using var json = JsonDocument.Parse(body);
        return json.RootElement.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("the token response has no access_token");
    }
}
