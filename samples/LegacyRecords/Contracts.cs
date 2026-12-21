namespace LegacyRecords;

internal sealed record MemberRecord(string Id, string Name, string Type);

internal sealed record HealthResponse(string Status);

internal sealed record SlowResponse(int WaitedMs);

internal sealed record ErrorResponse(string Error);

internal sealed record EchoResponse(
    string Method,
    string Path,
    string RawTarget,
    string QueryString,
    Dictionary<string, string[]> Headers,
    string Body,
    int BodyLength,
    string BodySha256);
