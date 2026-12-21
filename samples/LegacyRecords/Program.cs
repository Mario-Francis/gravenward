// Sample REST service for the records-rest route in the example policy (requirements 6.1).
// It has no access control on purpose: it plays an older system that relies on the gateway.
using System.Text.Json;
using LegacyRecords;

var builder = WebApplication.CreateBuilder(args);

// Never log request bodies, headers or query values. ASP.NET Core's own request logs
// include the query string, so keep its categories at Warning and above.
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

builder.Services.ConfigureHttpJsonOptions(
    options => options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);
builder.Services.AddSingleton(new RecordStore());

var app = builder.Build();
app.MapRecordEndpoints();
await app.RunAsync().ConfigureAwait(false);
