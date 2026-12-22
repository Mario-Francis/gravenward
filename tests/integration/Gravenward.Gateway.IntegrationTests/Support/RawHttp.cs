using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>One response read from a socket: for requests HttpClient will not send as written (CONNECT, upgrades, raw targets).</summary>
internal sealed record RawResponse(int StatusCode, IReadOnlyDictionary<string, string> Headers, string Body);

internal static class RawHttp
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    /// <summary>Sends <paramref name="request"/> as is and reads one response with a <c>Content-Length</c> body.</summary>
    public static async Task<RawResponse> SendAsync(int port, string request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        var token = timeout.Token;

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, token);
        await using var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), token);

        var received = new List<byte>();
        var buffer = new byte[4096];
        int headerEnd;
        while ((headerEnd = IndexOfHeaderEnd(received)) < 0)
        {
            var read = await stream.ReadAsync(buffer, token);
            if (read == 0)
            {
                throw new IOException("The connection closed before the response headers ended.");
            }

            received.AddRange(buffer.AsSpan(0, read));
        }

        var head = Encoding.ASCII.GetString(CollectionsMarshal.AsSpan(received)[..headerEnd]);
        var lines = head.Split("\r\n");
        var statusCode = int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }

        var body = received.Skip(headerEnd + 4).ToList();
        if (headers.TryGetValue("Transfer-Encoding", out var transferEncoding)
            && transferEncoding.Equals("chunked", StringComparison.OrdinalIgnoreCase))
        {
            // Read to the end, so the request must ask for Connection: close.
            int read;
            while ((read = await stream.ReadAsync(buffer, token)) > 0)
            {
                body.AddRange(buffer.AsSpan(0, read));
            }

            body = Dechunk(body);
        }
        else
        {
            var length = headers.TryGetValue("Content-Length", out var lengthText)
                ? int.Parse(lengthText, CultureInfo.InvariantCulture)
                : 0;
            while (body.Count < length)
            {
                var read = await stream.ReadAsync(buffer, token);
                if (read == 0)
                {
                    throw new IOException("The connection closed before the response body ended.");
                }

                body.AddRange(buffer.AsSpan(0, read));
            }
        }

        return new RawResponse(statusCode, headers, Encoding.UTF8.GetString(CollectionsMarshal.AsSpan(body)));
    }

    private static List<byte> Dechunk(List<byte> chunked)
    {
        var data = new List<byte>(chunked.Count);
        var position = 0;
        while (true)
        {
            var lineEnd = position;
            while (chunked[lineEnd] != '\r')
            {
                lineEnd++;
            }

            var sizeText = Encoding.ASCII.GetString(CollectionsMarshal.AsSpan(chunked)[position..lineEnd]).Split(';')[0];
            var size = int.Parse(sizeText, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            if (size == 0)
            {
                return data;
            }

            data.AddRange(CollectionsMarshal.AsSpan(chunked).Slice(lineEnd + 2, size));
            position = lineEnd + 2 + size + 2;
        }
    }

    private static int IndexOfHeaderEnd(List<byte> received)
    {
        for (var i = 0; i + 3 < received.Count; i++)
        {
            if (received[i] == '\r' && received[i + 1] == '\n' && received[i + 2] == '\r' && received[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }
}
