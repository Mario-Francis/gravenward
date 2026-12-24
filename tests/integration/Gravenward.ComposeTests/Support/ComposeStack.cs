using System.Diagnostics;
using System.Globalization;

namespace Gravenward.ComposeTests.Support;

/// <summary>
/// The running deploy/compose stack, as these settings name it:
/// <list type="bullet">
/// <item><c>GRAVENWARD_COMPOSE_GATEWAY</c>: the gateway's main port, such as <c>http://127.0.0.1:8080</c>.</item>
/// <item><c>GRAVENWARD_COMPOSE_HEALTH</c>: its health port, such as <c>http://127.0.0.1:8081</c>.</item>
/// <item><c>GRAVENWARD_COMPOSE_KEYCLOAK</c>: Keycloak from the host, such as <c>http://127.0.0.1:8180</c>.</item>
/// <item><c>GRAVENWARD_COMPOSE_FILE</c>: the compose file, for <c>docker compose logs</c> and <c>cp</c>.</item>
/// </list>
/// A test calls <see cref="Require"/> first, which skips it when any of them is not set.
/// </summary>
internal sealed class ComposeStack
{
    public const string GatewayVariable = "GRAVENWARD_COMPOSE_GATEWAY";
    public const string HealthVariable = "GRAVENWARD_COMPOSE_HEALTH";
    public const string KeycloakVariable = "GRAVENWARD_COMPOSE_KEYCLOAK";
    public const string FileVariable = "GRAVENWARD_COMPOSE_FILE";

    /// <summary>The gateway's audit folder in its container: section 8's default, which compose.yaml sets.</summary>
    public const string AuditFolder = "/var/lib/gravenward/audit";

    private static readonly TimeSpan _dockerTimeout = TimeSpan.FromSeconds(120);
    private static readonly Lazy<ComposeStack?> _current = new(Read);

    private ComposeStack(Uri gateway, Uri health, Uri keycloak, string composeFile)
    {
        Gateway = gateway;
        Health = health;
        Keycloak = keycloak;
        ComposeFile = composeFile;
    }

    public Uri Gateway { get; }

    public Uri Health { get; }

    public Uri Keycloak { get; }

    public string ComposeFile { get; }

    /// <summary>The stack, or the test is skipped when the settings do not name one.</summary>
    public static ComposeStack Require()
    {
        if (_current.Value is { } stack)
        {
            return stack;
        }

        Assert.Skip(
            $"No Compose stack: set {GatewayVariable}, {HealthVariable}, {KeycloakVariable} and {FileVariable}.");
        throw new InvalidOperationException("Assert.Skip returned.");
    }

    /// <summary>A client of <paramref name="baseAddress"/> that goes straight there, never through a proxy.</summary>
    public static HttpClient Client(Uri baseAddress) =>
        new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            BaseAddress = baseAddress,
            Timeout = TimeSpan.FromSeconds(30),
        };

    /// <summary>What the service wrote to its console in every run, without Compose's line prefix.</summary>
    public Task<string> LogsAsync(string service, CancellationToken cancellationToken) =>
        ComposeAsync(["logs", "--no-color", "--no-log-prefix", service], cancellationToken);

    /// <summary>
    /// Copies the gateway's audit folder out of its container, running or stopped, into a new folder under
    /// <paramref name="parent"/>, and returns that folder.
    /// </summary>
    public async Task<string> CopyAuditFolderAsync(string parent, CancellationToken cancellationToken)
    {
        var target = Path.Combine(parent, "audit");
        await ComposeAsync(["cp", "gateway:" + AuditFolder + "/.", target], cancellationToken);
        return target;
    }

    /// <summary>Runs <c>docker compose -f</c> <see cref="ComposeFile"/> with the arguments; returns stdout.</summary>
    public async Task<string> ComposeAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo("docker")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add("compose");
        startInfo.ArgumentList.Add("-f");
        startInfo.ArgumentList.Add(ComposeFile);
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("docker did not start.");
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_dockerTimeout);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException(string.Create(
                CultureInfo.InvariantCulture,
                $"docker compose {string.Join(' ', arguments)} took over {_dockerTimeout.TotalSeconds} s."));
        }

        var stdout = await output;
        var stderr = await error;
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(string.Create(
                CultureInfo.InvariantCulture,
                $"docker compose {string.Join(' ', arguments)} exited with {process.ExitCode}: {stderr}"));
        }

        return stdout;
    }

    private static ComposeStack? Read()
    {
        var gateway = Environment.GetEnvironmentVariable(GatewayVariable);
        var health = Environment.GetEnvironmentVariable(HealthVariable);
        var keycloak = Environment.GetEnvironmentVariable(KeycloakVariable);
        var composeFile = Environment.GetEnvironmentVariable(FileVariable);
        if (string.IsNullOrWhiteSpace(gateway)
            || string.IsNullOrWhiteSpace(health)
            || string.IsNullOrWhiteSpace(keycloak)
            || string.IsNullOrWhiteSpace(composeFile))
        {
            return null;
        }

        return new ComposeStack(
            new Uri(gateway, UriKind.Absolute),
            new Uri(health, UriKind.Absolute),
            new Uri(keycloak, UriKind.Absolute),
            Path.GetFullPath(composeFile));
    }
}

/// <summary>A new temp folder, deleted on dispose.</summary>
internal sealed class TempFolder : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("gravenward-compose-tests-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: a leftover temp folder must not fail the test.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort, as above.
        }
    }
}
