// CLI stub. Commands (verify, policy test, --version) are added in later tasks (T08, T09, T14).
// Exit code 2 means a usage error (VER-4).
await Console.Error.WriteLineAsync("gravenward: no commands are available yet.").ConfigureAwait(false);
return 2;
