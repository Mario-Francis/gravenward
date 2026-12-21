// Gateway host stub. Routing, token checks, policy and audit are added in later tasks (T08, T13).
var builder = WebApplication.CreateSlimBuilder(args);
var app = builder.Build();
await app.RunAsync().ConfigureAwait(false);
