using System.Collections.Concurrent;
using System.Diagnostics.Tracing;
using System.Globalization;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using Microsoft.IdentityModel.Abstractions;
using Microsoft.IdentityModel.Logging;

namespace Gravenward.Gateway.Tests.Tokens;

[CollectionDefinition(nameof(ProcessWideOutput), DisableParallelization = true)]
public sealed class ProcessWideOutput
{
}

// T07: IDN-8. Console output and the IdentityModel log are process-wide, so this runs alone.
[Collection(nameof(ProcessWideOutput))]
public sealed class TokenSecrecyTests
{
    [Fact]
    public async Task TokenTextNeverAppearsInOutput()
    {
        Assert.False(IdentityModelEventSource.ShowPII);
        Assert.False(IdentityModelEventSource.LogCompleteSecurityArtifact);

        var captured = new ConcurrentQueue<string>();
        using var consoleOut = new StringWriter(CultureInfo.InvariantCulture);
        using var consoleError = new StringWriter(CultureInfo.InvariantCulture);
        var originalOut = Console.Out;
        var originalError = Console.Error;
        var originalLogger = LogHelper.Logger;
        var originalLevel = IdentityModelEventSource.Logger.LogLevel;
        using var listener = new CapturingEventListener(captured);
        listener.EnableEvents(IdentityModelEventSource.Logger, EventLevel.Verbose);

        var tokens = new List<string>();
        var checks = new List<TokenCheck>();
        try
        {
            Console.SetOut(consoleOut);
            Console.SetError(consoleError);
            LogHelper.Logger = new CapturingIdentityLogger(captured);
            IdentityModelEventSource.Logger.LogLevel = EventLevel.Verbose;

            await RunValidationsAsync(tokens, checks);
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
            LogHelper.Logger = originalLogger;
            IdentityModelEventSource.Logger.LogLevel = originalLevel;
        }

        var output = string.Join('\n', captured) + consoleOut.ToString() + consoleError.ToString();
        Assert.Contains(checks, check => check.Succeeded);
        Assert.Contains(checks, check => !check.Succeeded);
        foreach (var token in tokens)
        {
            var parts = token.Split('.');
            foreach (var part in parts.Where(part => part.Length >= 16))
            {
                Assert.DoesNotContain(part, output, StringComparison.Ordinal);
                foreach (var check in checks)
                {
                    Assert.DoesNotContain(part, Describe(check), StringComparison.Ordinal);
                }
            }
        }
    }

    private static async Task RunValidationsAsync(List<string> tokens, List<TokenCheck> checks)
    {
        using var key = TestKey.Rsa("k1");
        using var unknown = TestKey.Rsa("unknown");
        using var attacker = TestKey.Rsa("k1");
        var idp = new FakeIdentityProvider("idp", "https://idp.example.test/realms/x", key);
        await using var gateway = new TestGateway(idp);
        await gateway.LoadAllAsync();
        var now = gateway.Time.Now;

        var expired = TestTokens.Claims(idp.DiscoveryIssuer, now);
        expired["exp"] = now.AddHours(-1).ToUnixTimeSeconds();
        var wrongAudience = TestTokens.Claims(idp.DiscoveryIssuer, now);
        wrongAudience["aud"] = "someone-else";
        var wrongIssuer = TestTokens.Claims("https://elsewhere.example.test", now);
        var valid = TestTokens.Claims(idp.DiscoveryIssuer, now);

        tokens.Add(TestTokens.Sign(key, valid));
        tokens.Add(TestTokens.Sign(key, expired));
        tokens.Add(TestTokens.Sign(key, wrongAudience));
        tokens.Add(TestTokens.Sign(key, wrongIssuer));
        tokens.Add(TestTokens.Sign(attacker, valid));
        tokens.Add(TestTokens.Sign(unknown, valid));
        tokens.Add(TestTokens.TamperSignature(TestTokens.Sign(key, valid)));
        tokens.Add(TestTokens.Unsigned(valid));
        tokens.Add(TestTokens.Hs256WithPublicKey(key, valid));
        tokens.Add(TestTokens.JweShaped() + "padding-padding-padding");
        tokens.Add("eyJhbGciOiJSUzI1NiJ9!!.eyJzdWIiOiJ4In0$$.not-base64url-signature%%");

        foreach (var token in tokens)
        {
            checks.Add(await gateway.ValidateAsync(token));
        }

        idp.Unreachable = true;
        checks.Add(await gateway.ValidateAsync(TestTokens.Sign(unknown, valid)));
    }

    private static string Describe(TokenCheck check) =>
        string.Join('|', check.Reason, check.IssuerName, check.Subject, check.Client, string.Join(',', check.Roles), string.Join(',', check.Scopes));

    private sealed class CapturingIdentityLogger : IIdentityLogger
    {
        private readonly ConcurrentQueue<string> _messages;

        public CapturingIdentityLogger(ConcurrentQueue<string> messages)
        {
            _messages = messages;
        }

        public bool IsEnabled(EventLogLevel eventLogLevel) => true;

        public void Log(LogEntry entry) => _messages.Enqueue(entry.Message ?? string.Empty);
    }

    private sealed class CapturingEventListener : EventListener
    {
        private readonly ConcurrentQueue<string> _messages;

        public CapturingEventListener(ConcurrentQueue<string> messages)
        {
            _messages = messages;
        }

        protected override void OnEventWritten(EventWrittenEventArgs eventData)
        {
            if (eventData.Payload is null)
            {
                return;
            }

            foreach (var item in eventData.Payload)
            {
                _messages.Enqueue(item?.ToString() ?? string.Empty);
            }
        }
    }
}
