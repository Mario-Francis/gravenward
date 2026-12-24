using System.Globalization;
using System.Text;

namespace Gravenward.SecurityTests.Support;

/// <summary>
/// Requests written byte for byte, so the gateway receives each target and header exactly as a test wrote it;
/// HttpClient would normalize a target through <see cref="Uri"/>. Every request carries the positive control header,
/// which an allowed request must still have when it reaches the older system.
/// </summary>
internal static class RawRequest
{
    public const string Host = "gateway.example.test";
    public const string ControlHeader = "X-Control";
    public const string ControlValue = "kept";

    // Encoding.ASCII would send '?' for any other character; a target that is not ASCII goes by GetBytes.
    private static readonly Encoding _ascii =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    /// <summary>A GET with an ASCII target; other characters throw <see cref="EncoderFallbackException"/>.</summary>
    public static byte[] Get(string target, string? token, params ReadOnlySpan<string> headers) =>
        Build("GET", _ascii.GetBytes(target), token, headers, body: null);

    /// <summary>A GET whose target is the given bytes, which may be outside ASCII.</summary>
    public static byte[] GetBytes(byte[] target, string? token) => Build("GET", target, token, [], body: null);

    /// <param name="connection">
    /// The <c>Connection</c> value; <c>close</c> lets a chunked answer be read to its end.
    /// </param>
    public static byte[] Build(
        string method,
        byte[] target,
        string? token,
        ReadOnlySpan<string> headers,
        string? body,
        string connection = "close")
    {
        var head = new StringBuilder();
        foreach (var header in headers)
        {
            head.Append(header).Append("\r\n");
        }

        head.Append(ControlHeader).Append(": ").Append(ControlValue).Append("\r\n");
        if (token is not null)
        {
            head.Append("Authorization: Bearer ").Append(token).Append("\r\n");
        }

        var bodyBytes = body is null ? null : Encoding.UTF8.GetBytes(body);
        if (bodyBytes is not null)
        {
            head.Append("Content-Length: ")
                .Append(bodyBytes.Length.ToString(CultureInfo.InvariantCulture))
                .Append("\r\n");
        }

        head.Append("Connection: ").Append(connection).Append("\r\n\r\n");

        using var request = new MemoryStream();
        request.Write(_ascii.GetBytes(method + " "));
        request.Write(target);
        request.Write(_ascii.GetBytes(" HTTP/1.1\r\nHost: " + Host + "\r\n"));
        request.Write(_ascii.GetBytes(head.ToString()));
        if (bodyBytes is not null)
        {
            request.Write(bodyBytes);
        }

        return request.ToArray();
    }
}
