// Exit code 2 means a usage error (VER-4).
await Console.Error.WriteLineAsync("gravenward: no commands are available yet.").ConfigureAwait(false);
return 2;
