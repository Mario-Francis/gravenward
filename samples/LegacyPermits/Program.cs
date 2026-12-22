using LegacyPermits;

return await PermitsApp.RunAsync(args, Environment.GetEnvironmentVariable, Console.Error).ConfigureAwait(false);
