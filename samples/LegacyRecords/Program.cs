// No access control on purpose: it plays an older system that relies on the gateway.
using System.Text.Json;
using LegacyRecords;

var builder = WebApplication.CreateBuilder(args);

// ASP.NET Core's request logs include the query string, which must never be logged.
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

builder.Services.ConfigureHttpJsonOptions(
    options => options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);
builder.Services.AddSingleton(new RecordStore());

var app = builder.Build();
app.MapRecordEndpoints();
await app.RunAsync().ConfigureAwait(false);
