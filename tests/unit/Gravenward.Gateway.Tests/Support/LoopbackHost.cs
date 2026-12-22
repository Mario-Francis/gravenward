using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>A real host on free loopback ports, started the way the integration tests' gateway server starts it.</summary>
internal sealed class LoopbackHost : IAsyncDisposable
{
    private const int _startAttempts = 5;

    private LoopbackHost(WebApplication app, int[] ports)
    {
        App = app;
        Ports = ports;
    }

    public WebApplication App { get; }

    public IReadOnlyList<int> Ports { get; }

    /// <summary>
    /// Builds the host with <paramref name="portCount"/> free loopback ports and starts it. When another process takes one
    /// of the ports between choosing and binding it, the host is built again with new ports.
    /// </summary>
    public static async Task<LoopbackHost> StartAsync(int portCount, Func<int[], WebApplication> build, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            var ports = FreeLoopbackPorts(portCount);
            var app = build(ports);
            try
            {
                await app.StartAsync(cancellationToken);
                return new LoopbackHost(app, ports);
            }
            catch (IOException) when (attempt < _startAttempts)
            {
                await app.DisposeAsync();
            }
            catch
            {
                await app.DisposeAsync();
                throw;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await App.StopAsync(CancellationToken.None);
        await App.DisposeAsync();
    }

    // Bound together so they differ; released just before the host binds them.
    private static int[] FreeLoopbackPorts(int count)
    {
        var sockets = new List<Socket>(count);
        try
        {
            for (var i = 0; i < count; i++)
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sockets.Add(socket);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            }

            return [.. sockets.Select(socket => ((IPEndPoint)socket.LocalEndPoint!).Port)];
        }
        finally
        {
            foreach (var socket in sockets)
            {
                socket.Dispose();
            }
        }
    }
}
