using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>A response's status and headers as received, every line of a repeated header kept in order.</summary>
internal sealed record RawHead(int StatusCode, IReadOnlyDictionary<string, IReadOnlyList<string>> Headers)
{
    /// <summary>The single value of a header, or null when it was not received; fails on more than one line.</summary>
    public string? Header(string name) => Headers.TryGetValue(name, out var values) ? Assert.Single(values) : null;
}

/// <summary>One response read from a socket: for requests HttpClient will not send as written (CONNECT, upgrades, raw targets).</summary>
internal sealed record RawResponse(RawHead Head, string Body)
{
    public int StatusCode => Head.StatusCode;

    public IReadOnlyDictionary<string, IReadOnlyList<string>> Headers => Head.Headers;

    /// <summary>The single value of a header, or null when it was not received; fails on more than one line.</summary>
    public string? Header(string name) => Head.Header(name);
}

internal static class RawHttp
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    // Encoding.ASCII would send '?' for any other character; a request that is not ASCII goes as bytes.
    private static readonly Encoding _ascii =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    /// <summary>
    /// Sends <paramref name="request"/> as is and reads one response with a <c>Content-Length</c> body. Throws
    /// <see cref="EncoderFallbackException"/> when the request is not ASCII.
    /// </summary>
    public static Task<RawResponse> SendAsync(int port, string request, CancellationToken cancellationToken) =>
        SendAsync(port, _ascii.GetBytes(request), cancellationToken);

    /// <summary>
    /// As above, for a request with bytes that are not ASCII, such as a raw UTF-8 or control byte in the target.
    /// </summary>
    public static async Task<RawResponse> SendAsync(int port, byte[] request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        var token = timeout.Token;

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, token);
        await using var stream = client.GetStream();
        await stream.WriteAsync(request, token);

        var (head, body) = await ReadHeadAsync(stream, token);
        var buffer = new byte[4096];
        if (head.Header("Transfer-Encoding") is { } transferEncoding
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
            var length = head.Header("Content-Length") is { } lengthText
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

        return new RawResponse(head, Encoding.UTF8.GetString(CollectionsMarshal.AsSpan(body)));
    }

    /// <summary>
    /// Reads from <paramref name="stream"/> until the response headers have ended. Returns them and the bytes already read
    /// past them.
    /// </summary>
    public static async Task<(RawHead Head, List<byte> Remainder)> ReadHeadAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var received = new List<byte>();
        var buffer = new byte[4096];
        int headerEnd;
        while ((headerEnd = IndexOfHeaderEnd(received)) < 0)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                throw new IOException("The connection closed before the response headers ended.");
            }

            received.AddRange(buffer.AsSpan(0, read));
        }

        var text = Encoding.ASCII.GetString(CollectionsMarshal.AsSpan(received)[..headerEnd]);
        var lines = text.Split("\r\n");
        var statusCode = int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            var name = line[..colon].Trim();
            if (!headers.TryGetValue(name, out var values))
            {
                values = [];
                headers.Add(name, values);
            }

            values.Add(line[(colon + 1)..].Trim());
        }

        var head = new RawHead(
            statusCode,
            headers.ToDictionary(pair => pair.Key, pair => (IReadOnlyList<string>)pair.Value, StringComparer.OrdinalIgnoreCase));
        var bodyStart = headerEnd + 4;
        return (head, received.GetRange(bodyStart, received.Count - bodyStart));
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
