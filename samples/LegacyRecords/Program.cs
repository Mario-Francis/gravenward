// No access control on purpose: it plays an older system that relies on the gateway.
using LegacyRecords;

var app = RecordsApp.Build(args);
await app.RunAsync().ConfigureAwait(false);
