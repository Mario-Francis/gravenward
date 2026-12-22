using System.Text.Json;

namespace LegacyRecords;

/// <summary>Builds the LegacyRecords app, so tests can start the real app on Kestrel with a free port.</summary>
public static class RecordsApp
{
    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        // ASP.NET Core's request logs include the query string, which must never be logged.
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

        builder.Services.ConfigureHttpJsonOptions(
            options => options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);
        builder.Services.AddSingleton(new RecordStore());

        var app = builder.Build();
        app.MapRecordEndpoints();
        return app;
    }
}
