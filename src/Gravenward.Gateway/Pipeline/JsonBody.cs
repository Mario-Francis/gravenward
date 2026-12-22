using System.Buffers;
using System.Text.Json;

namespace Gravenward.Gateway.Pipeline;

/// <summary>Small JSON response bodies written by the gateway itself: errors (RTE-11) and health (OPS-2).</summary>
internal static class JsonBody
{
    public const string ContentType = "application/json; charset=utf-8";

    /// <summary>A JSON object of string properties, in the order given.</summary>
    public static byte[] Object(params ReadOnlySpan<(string Name, string Value)> properties)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in properties)
            {
                writer.WriteString(name, value);
            }

            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static async Task WriteAsync(HttpResponse response, int statusCode, byte[] body, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(body);

        response.StatusCode = statusCode;
        response.ContentType = ContentType;
        response.ContentLength = body.Length;
        await response.Body.WriteAsync(body, cancellationToken);
    }
}
