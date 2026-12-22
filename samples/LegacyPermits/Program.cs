using LegacyPermits;

var builder = WebApplication.CreateBuilder(args);

// Keep the framework's per-request lines (they include the full URL) out of the log.
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = PermitService.MaxBodyBytes);

builder.Services.AddSingleton<PermitStore>();
builder.Services.AddSingleton<PermitService>();

var app = builder.Build();

// Other methods on this path get 405 from routing.
app.MapPost(PermitService.Path, (HttpContext context, PermitService service) => service.HandleAsync(context));

await app.RunAsync().ConfigureAwait(false);
