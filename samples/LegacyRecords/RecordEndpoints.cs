using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;

namespace LegacyRecords;

internal static class RecordEndpoints
{
    // Longer than the gateway's 30 s default upstream timeout (RTE-8).
    public const int DefaultSlowDelayMs = 35_000;
    public const int MaxSlowDelayMs = 120_000;
    // Above the gateway's default 10 MB route limit (RTE-9), so the gateway's limit is the one tested.
    public const int MaxEchoBodyBytes = 16 * 1024 * 1024;

    public static void MapRecordEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/records/health", () => Results.Ok(new HealthResponse("ok")));
        app.MapGet("/api/records/slow", SlowAsync);

        // Echo for RTE-3 tests: any method, with or without extra path segments.
        app.Map("/api/records/echo", EchoAsync);
        app.Map("/api/records/echo/{**rest}", EchoAsync);

        app.MapGet("/api/records", (RecordStore store) => Results.Ok(store.List()));
        app.MapGet("/api/records/{id}", GetRecord);
        app.MapPost("/api/records", CreateRecord);
        app.MapDelete("/api/records/{id}", DeleteRecord);
    }

    private static IResult GetRecord(string id, RecordStore store) =>
        store.Find(id) is { } record
            ? Results.Ok(record)
            : Results.NotFound(new ErrorResponse("record_not_found"));

    private static IResult CreateRecord(JsonElement body, RecordStore store)
    {
        var name = ReadString(body, "name");
        var type = ReadString(body, "type");
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(type))
        {
            return Results.BadRequest(new ErrorResponse("name_and_type_required"));
        }

        var record = store.Add(name.Trim(), type.Trim());
        return Results.Created($"/api/records/{record.Id}", record);
    }

    private static IResult DeleteRecord(string id, RecordStore store) =>
        store.Remove(id)
            ? Results.NoContent()
            : Results.NotFound(new ErrorResponse("record_not_found"));

    private static async Task<IResult> SlowAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        var delayMs = DefaultSlowDelayMs;
        var values = request.Query["delay_ms"];
        if (values.Count > 0
            && (values.Count > 1
                || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out delayMs)
                || delayMs > MaxSlowDelayMs))
        {
            return Results.BadRequest(new ErrorResponse("invalid_delay_ms"));
        }

        try
        {
            // cancellationToken is RequestAborted, so the wait stops when the caller disconnects.
            await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Results.Empty;
        }

        return Results.Ok(new SlowResponse(delayMs));
    }

    // Echoes headers back on purpose (test service). Nothing here is logged.
    private static async Task<IResult> EchoAsync(HttpContext context, CancellationToken cancellationToken)
    {
        var request = context.Request;
        var body = await ReadBodyAsync(request, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return Results.Json(
                new ErrorResponse("body_too_large"),
                statusCode: StatusCodes.Status413PayloadTooLarge);
        }

        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in request.Headers)
        {
            headers[header.Key] = header.Value.Select(v => v ?? string.Empty).ToArray();
        }

        var response = new EchoResponse(
            Method: request.Method,
            Path: request.Path.Value ?? string.Empty,
            RawTarget: context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? string.Empty,
            QueryString: request.QueryString.Value ?? string.Empty,
            Headers: headers,
            Body: Encoding.UTF8.GetString(body),
            BodyLength: body.Length,
            BodySha256: Convert.ToHexStringLower(SHA256.HashData(body)));
        return Results.Ok(response);
    }

    // Returns null when the body is larger than MaxEchoBodyBytes.
    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        if (request.ContentLength > MaxEchoBodyBytes)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await request.Body.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxEchoBodyBytes)
            {
                return null;
            }

            buffer.Write(chunk.AsSpan(0, read));
        }

        return buffer.ToArray();
    }

    private static string? ReadString(JsonElement body, string property) =>
        body.ValueKind == JsonValueKind.Object
        && body.TryGetProperty(property, out var value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
