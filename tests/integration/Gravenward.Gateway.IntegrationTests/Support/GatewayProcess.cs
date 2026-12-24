using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// The built gateway run as a separate operating-system process with <c>dotnet Gravenward.Gateway.dll</c>, for tests
/// that need another process, such as one holding the audit lock (AUD-13), the startup warning (IDN-12) or a SIGTERM
/// (OPS-3). It runs from the gateway project's own output folder, which has its runtimeconfig.json and deps.json; the
/// test project's build records that path (see the csproj). It is killed when disposed.
/// </summary>
internal sealed class GatewayProcess : IAsyncDisposable
{
    private const string _gatewayDllKey = "GravenwardGatewayDll";
    private const int _startAttempts = 3;
    private static readonly TimeSpan _readyTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan _exitTimeout = TimeSpan.FromSeconds(30);

    private readonly Process _process;
    private readonly StringBuilder _output;
    private readonly string _policyFolder;

    private GatewayProcess(Process process, StringBuilder output, string policyFolder, int mainPort, int healthPort)
    {
        _process = process;
        _output = output;
        _policyFolder = policyFolder;
        Address = new Uri(string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{mainPort}/"));
        HealthAddress = new Uri(string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{healthPort}/"));
    }

    public Uri Address { get; }

    public Uri HealthAddress { get; }

    public bool HasExited => _process.HasExited;

    /// <summary>What the process wrote to stdout and stderr so far, for assertion messages.</summary>
    public string Output
    {
        get
        {
            lock (_output)
            {
                return _output.ToString();
            }
        }
    }

    /// <summary>
    /// Starts the gateway with <paramref name="policyYaml"/> on <paramref name="auditDirectory"/> and two free loopback
    /// ports, and waits until its <c>/healthz/ready</c> answers 200 and it has said that it listens on both ports (see
    /// <see cref="WaitUntilReadyAsync"/>). A process that exits first is started again on other ports, so the folder
    /// may hold the start entries of more than one run.
    /// </summary>
    /// <param name="environment">More gateway settings, such as <c>GRAVENWARD_ALLOW_HTTP_ISSUERS</c>.</param>
    public static async Task<GatewayProcess> StartReadyAsync(
        string policyYaml,
        string auditDirectory,
        CancellationToken cancellationToken,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var policyFolder = Directory.CreateTempSubdirectory("gravenward-policy-").FullName;
        var policyPath = Path.Combine(policyFolder, "policy.yaml");
        await File.WriteAllTextAsync(policyPath, policyYaml, cancellationToken);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) };
        for (var attempt = 1; ; attempt++)
        {
            var (mainPort, healthPort) = LoopbackPorts.Pair();
            var output = new StringBuilder();
            Process process;
            try
            {
                process = Start(policyPath, auditDirectory, mainPort, healthPort, output, environment);
            }
            catch
            {
                DeleteFolder(policyFolder);
                throw;
            }

            var gateway = new GatewayProcess(process, output, policyFolder, mainPort, healthPort);
            bool ready;
            try
            {
                ready = await gateway.WaitUntilReadyAsync(client, cancellationToken);
            }
            catch
            {
                await gateway.DisposeAsync();
                throw;
            }

            if (ready)
            {
                return gateway;
            }

            // An exit before ready is most likely another process taking a port between choosing and binding it. Waiting
            // for the exit also waits for the rest of its output.
            var exited = gateway.HasExited;
            if (exited)
            {
                await gateway.KillAsync(cancellationToken);
            }

            var message = string.Create(
                CultureInfo.InvariantCulture,
                $"the gateway process {(exited ? "exited" : "was not ready")} within {_readyTimeout.TotalSeconds} s:\n{gateway.Output}");
            if (!exited || attempt == _startAttempts)
            {
                await gateway.DisposeAsync();
                throw new TimeoutException(message);
            }

            gateway.DisposeProcess();
        }
    }

    /// <summary>
    /// Runs the gateway with <paramref name="policyYaml"/> until it exits by itself, as when its startup fails, and
    /// returns its exit code and what it wrote to stdout and stderr. A process that has not exited within the exit
    /// timeout is killed, and the test fails.
    /// </summary>
    /// <param name="environment">More gateway settings; one of the listen addresses can be given here too.</param>
    public static async Task<(int ExitCode, string Output)> RunUntilExitAsync(
        string policyYaml,
        string auditDirectory,
        CancellationToken cancellationToken,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var policyFolder = Directory.CreateTempSubdirectory("gravenward-policy-").FullName;
        try
        {
            var policyPath = Path.Combine(policyFolder, "policy.yaml");
            await File.WriteAllTextAsync(policyPath, policyYaml, cancellationToken);
            var (mainPort, healthPort) = LoopbackPorts.Pair();
            var output = new StringBuilder();
            using var process = Start(policyPath, auditDirectory, mainPort, healthPort, output, environment);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_exitTimeout);
            try
            {
                // Also waits for the end of its output.
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"the gateway process did not exit within {_exitTimeout.TotalSeconds} s:\n{Text(output)}"));
            }

            return (process.ExitCode, Text(output));
        }
        finally
        {
            DeleteFolder(policyFolder);
        }
    }

    /// <summary>Kills the process, so that it ends without stopping (no graceful shutdown), and waits for it.</summary>
    public async Task KillAsync(CancellationToken cancellationToken)
    {
        try
        {
            _process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // It has already exited.
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_exitTimeout);
        await _process.WaitForExitAsync(timeout.Token);
    }

    /// <summary>
    /// Sends SIGTERM, as a container platform does to stop a container, and waits for the process to exit. There is no
    /// Process API for it, so the system's <c>kill</c> sends it.
    /// </summary>
    public async Task TerminateAsync(CancellationToken cancellationToken)
    {
        var kill = new ProcessStartInfo("kill") { UseShellExecute = false };
        kill.ArgumentList.Add("-TERM");
        kill.ArgumentList.Add(_process.Id.ToString(CultureInfo.InvariantCulture));
        using (var sender = Process.Start(kill) ?? throw new InvalidOperationException("kill did not start."))
        {
            await sender.WaitForExitAsync(cancellationToken);
            if (sender.ExitCode != 0)
            {
                throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"kill -TERM exited with {sender.ExitCode}."));
            }
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_exitTimeout);
        await _process.WaitForExitAsync(timeout.Token);
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        try
        {
            await KillAsync(CancellationToken.None);
        }
        finally
        {
            DisposeProcess();
            DeleteFolder(_policyFolder);
        }
    }

    private static Process Start(
        string policyPath,
        string auditDirectory,
        int mainPort,
        int healthPort,
        StringBuilder output,
        IReadOnlyDictionary<string, string>? environment)
    {
        var gatewayDll = GatewayDll();
        var startInfo = new ProcessStartInfo(DotnetHost())
        {
            WorkingDirectory = Path.GetDirectoryName(gatewayDll)!,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add(gatewayDll);

        // Only these gateway settings, whatever the test run has set; and no telemetry setting unless a test gives one,
        // so that a developer's collector is never sent the test's telemetry.
        var inherited = startInfo.Environment.Keys
            .Where(key => key.StartsWith("GRAVENWARD_", StringComparison.Ordinal)
                || key.StartsWith("OTEL_", StringComparison.Ordinal))
            .ToList();
        foreach (var name in inherited)
        {
            startInfo.Environment.Remove(name);
        }

        startInfo.Environment["GRAVENWARD_POLICY_PATH"] = policyPath;
        startInfo.Environment["GRAVENWARD_AUDIT_DIR"] = auditDirectory;
        startInfo.Environment["GRAVENWARD_LISTEN"] = string.Create(CultureInfo.InvariantCulture, $"127.0.0.1:{mainPort}");
        startInfo.Environment["GRAVENWARD_HEALTH_LISTEN"] = string.Create(CultureInfo.InvariantCulture, $"127.0.0.1:{healthPort}");
        foreach (var (name, value) in environment ?? new Dictionary<string, string>())
        {
            startInfo.Environment[name] = value;
        }

        var process = new Process { StartInfo = startInfo };
        process.OutputDataReceived += (_, line) => Append(output, line.Data);
        process.ErrorDataReceived += (_, line) => Append(output, line.Data);
        try
        {
            if (!process.Start())
            {
                throw new InvalidOperationException("The gateway process did not start.");
            }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            return process;
        }
        catch
        {
            process.Dispose();
            throw;
        }
    }

    private static void DeleteFolder(string folder)
    {
        try
        {
            Directory.Delete(folder, recursive: true);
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

    private static string Text(StringBuilder output)
    {
        lock (output)
        {
            return output.ToString();
        }
    }

    private static void Append(StringBuilder output, string? line)
    {
        if (line is null)
        {
            return;
        }

        lock (output)
        {
            output.AppendLine(line);
        }
    }

    private static string GatewayDll()
    {
        var path = typeof(GatewayProcess).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .SingleOrDefault(attribute => string.Equals(attribute.Key, _gatewayDllKey, StringComparison.Ordinal))?.Value;
        if (string.IsNullOrEmpty(path))
        {
            throw new InvalidOperationException($"The test assembly has no {_gatewayDllKey} metadata; see the csproj.");
        }

        // The gateway runs from its own output folder, where its runtimeconfig.json says which runtime to load.
        var runtimeConfig = Path.ChangeExtension(path, ".runtimeconfig.json");
        if (!File.Exists(path) || !File.Exists(runtimeConfig))
        {
            throw new InvalidOperationException($"{path} or {runtimeConfig} does not exist; build the gateway first.");
        }

        return path;
    }

    // The same dotnet host as the test where it runs under one; otherwise the one the dotnet CLI names, or PATH's.
    private static string DotnetHost()
    {
        var current = Environment.ProcessPath;
        if (current is not null
            && string.Equals(Path.GetFileNameWithoutExtension(current), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return current;
        }

        var hostPath = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        return !string.IsNullOrEmpty(hostPath) && File.Exists(hostPath) ? hostPath : "dotnet";
    }

    private void DisposeProcess() => _process.Dispose();

    // Whether the host's lifetime lines so far name both of this process's addresses (see WaitUntilReadyAsync). The
    // console lines are JSON with the message last, so an address ends there with the closing quote, which also keeps
    // port 1234 from matching 12345.
    private bool ListensOnOwnPorts()
    {
        var lines = Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => line.Contains("\"category\":\"Microsoft.Hosting.Lifetime\"", StringComparison.Ordinal))
            .ToList();
        return ListensOn(lines, Address) && ListensOn(lines, HealthAddress);
    }

    private static bool ListensOn(List<string> lifetimeLines, Uri address)
    {
        var listening = string.Create(
            CultureInfo.InvariantCulture,
            $"{address.Scheme}://{address.Host}:{address.Port}\"");
        return lifetimeLines.Exists(line => line.Contains(listening, StringComparison.Ordinal));
    }

    // Ready once the health port answers 200 and this process has said that it listens on both of its ports. The ports
    // are free when they are chosen, not reserved: another test's gateway, in this process or another, can bind the
    // same port as its own health port before this one does. That gateway's 200 is not this one's, which then fails to
    // bind the port and exits, leaving nothing on its main port; so a 200 counts only from a process that is still
    // running and whose host has logged that it listens on both (the "Now listening on" lines of
    // Microsoft.Hosting.Lifetime, written once Kestrel has bound every endpoint).
    private async Task<bool> WaitUntilReadyAsync(HttpClient client, CancellationToken cancellationToken)
    {
        var readyUri = new Uri(HealthAddress, "/healthz/ready");
        var deadline = DateTime.UtcNow + _readyTimeout;
        while (DateTime.UtcNow < deadline && !HasExited)
        {
            try
            {
                using var response = await client.GetAsync(readyUri, cancellationToken);
                if (response.StatusCode == HttpStatusCode.OK && ListensOnOwnPorts() && !HasExited)
                {
                    return true;
                }
            }
            catch (HttpRequestException)
            {
                // Not listening yet.
            }
            catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // This request timed out; try again.
            }

            await Task.Delay(100, cancellationToken);
        }

        return false;
    }
}
