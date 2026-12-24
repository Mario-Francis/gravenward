using System.Text;
using System.Xml;
using Gravenward.Core.Soap;

namespace Gravenward.SecurityTests.Fuzzing;

// TST-6 (Should): fuzzing of the SOAP operation reader (POL-6) against invariants. Inputs are random requests near a
// valid one (SoapInputs), the same requests with bytes changed, and random bytes.
public sealed class SoapFuzzTests
{
    // Far above every generated body, so that only the tests that are about the limit meet it.
    private const long _largeLimit = 1024 * 1024;

    private static readonly string[] _contentTypes =
        ["text/xml", "application/soap+xml", "text/xml; charset=utf-16", "application/soap+xml; action=GetPermit"];

    private static readonly SoapReadOutcome[] _invalidXmlOrTooLarge =
        [SoapReadOutcome.InvalidXml, SoapReadOutcome.BodyTooLarge];

    // No exception but cancellation, never more than limit + 1 bytes read, the same answer twice, and an Ok answer
    // only with a non-empty operation (an NCName, the Body's one child) that every non-empty action agrees with, and a
    // limit at least the body's length.
    [Fact]
    public async Task ReaderKeepsItsInvariantsOnNearlyValidRequests()
    {
        await Fuzz.CheckAsync(
            "soap-near-valid",
            3_000,
            random =>
            {
                var soap = SoapInputs.Generate(random);
                var length = Encoding.UTF8.GetByteCount(SoapInputs.Render(soap, SoapStyle.Compact));
                return (Soap: soap, Limit: (long)Math.Max(0, length + random.Next(-40, 200)));
            },
            input => input.Soap.Describe(SoapStyle.Compact, input.Limit),
            async input =>
            {
                var body = Encoding.UTF8.GetBytes(SoapInputs.Render(input.Soap, SoapStyle.Compact));
                var soap = input.Soap;
                var result = await ReadTwiceAsync(soap.Method, soap.ContentType, soap.SoapAction, body, input.Limit);
                if (result.Outcome != SoapReadOutcome.Ok)
                {
                    return;
                }

                Assert.True(body.Length <= input.Limit, "Ok with a body over the limit");
                var operation = result.Operation;
                Assert.NotNull(operation);
                Assert.NotEmpty(operation);
                XmlConvert.VerifyNCName(operation);
                Assert.Equal(operation, Assert.Single(soap.Body).LocalName);
                AssertAgrees(soap.SoapAction, operation);
                AssertAgrees(soap.ContentTypeAction, operation);
                var wsaActions = soap.Header?.Where(IsWsaAction).ToArray() ?? Array.Empty<HeaderChild>();
                foreach (var wsaAction in wsaActions)
                {
                    AssertAgrees(wsaAction.Text, operation);
                }
            });
    }

    // Prefixes, default namespaces, whitespace and comments between elements change neither the outcome nor the
    // operation.
    [Fact]
    public async Task StyleDoesNotChangeTheResult()
    {
        await Fuzz.CheckAsync(
            "soap-style",
            1_500,
            random => SoapInputs.Generate(random),
            soap => soap.Describe(SoapStyle.Compact, _largeLimit),
            async soap =>
            {
                var expected = await ReadAsync(soap, SoapStyle.Compact, _largeLimit);
                foreach (var style in SoapStyle.Variants)
                {
                    var result = await ReadAsync(soap, style, _largeLimit);
                    Assert.Equal((expected.Outcome, expected.Operation), (result.Outcome, result.Operation));
                }
            });
    }

    // Once the checks before the body pass, any DOCTYPE is invalid_xml, or body_too_large when the body is over the
    // limit.
    [Fact]
    public async Task AnyDoctypeIsInvalidXml()
    {
        await Fuzz.CheckAsync(
            "soap-doctype",
            1_500,
            random =>
            {
                var soap = SoapInputs.Generate(random, validHeaders: true, doctype: SoapInputs.RandomDoctype(random));
                return (Soap: soap, Style: AnyStyle(random), Limit: Limit(random));
            },
            input => input.Soap.Describe(input.Style, input.Limit),
            async input =>
            {
                var result = await ReadAsync(input.Soap, input.Style, input.Limit);
                Assert.Contains(result.Outcome, _invalidXmlOrTooLarge);
            });
    }

    // More than 64 levels anywhere in the envelope is invalid_xml (or body_too_large over the limit).
    [Fact]
    public async Task NestingDeeperThan64IsInvalidXml()
    {
        await Fuzz.CheckAsync(
            "soap-depth",
            1_000,
            random =>
            {
                var soap = SoapInputs.Generate(random, validHeaders: true, deepLevels: random.Next(63, 90));
                return (Soap: soap, Style: AnyStyle(random), Limit: Limit(random));
            },
            input => input.Soap.Describe(input.Style, input.Limit),
            async input =>
            {
                var result = await ReadAsync(input.Soap, input.Style, input.Limit);
                Assert.Contains(result.Outcome, _invalidXmlOrTooLarge);
            });
    }

    // An Ok body stays Ok, with the same operation, under any larger limit.
    [Fact]
    public async Task OkStaysOkUnderALargerLimit()
    {
        await Fuzz.CheckAsync(
            "soap-limit",
            2_000,
            random => (
                Soap: SoapInputs.Generate(random, validHeaders: true),
                Slack: random.Next(0, 64),
                More: random.Next(1, 5_000)),
            input => input.Soap.Describe(SoapStyle.Compact, Length(input.Soap) + input.Slack),
            async input =>
            {
                var length = Length(input.Soap);
                var limit = length + (long)input.Slack;
                var result = await ReadAsync(input.Soap, SoapStyle.Compact, limit);
                if (result.Outcome != SoapReadOutcome.Ok)
                {
                    return;
                }

                var exact = await ReadAsync(input.Soap, SoapStyle.Compact, length);
                var larger = await ReadAsync(input.Soap, SoapStyle.Compact, limit + input.More);
                Assert.Equal((SoapReadOutcome.Ok, result.Operation), (exact.Outcome, exact.Operation));
                Assert.Equal((SoapReadOutcome.Ok, result.Operation), (larger.Outcome, larger.Operation));
                var under = await ReadAsync(input.Soap, SoapStyle.Compact, length - 1);
                Assert.Equal(SoapReadOutcome.BodyTooLarge, under.Outcome);
            });
    }

    // Changed bytes: no exception but cancellation, at most limit + 1 bytes read, the same answer twice.
    [Fact]
    public async Task ReaderNeverFailsOnChangedBytes()
    {
        await Fuzz.CheckAsync(
            "soap-mutated",
            3_000,
            random =>
            {
                var soap = SoapInputs.Generate(random, validHeaders: random.Next(4) != 0);
                var body = SoapInputs.Mutate(random, Encoding.UTF8.GetBytes(SoapInputs.Render(soap, AnyStyle(random))));
                return (Soap: soap, Body: body, Limit: (long)Math.Max(0, body.Length + random.Next(-20, 100)));
            },
            input => input.Soap.Method + ", Content-Type " + Fuzz.Escape(input.Soap.ContentType ?? "(none)")
                + ", SOAPAction " + Fuzz.Escape(input.Soap.SoapAction ?? "(none)")
                + ", body " + Fuzz.Escape(input.Body),
            input => ReadTwiceAsync(
                input.Soap.Method, input.Soap.ContentType, input.Soap.SoapAction, input.Body, input.Limit));
    }

    // Random bytes with valid and invalid request headers.
    [Fact]
    public async Task ReaderNeverFailsOnRandomBytes()
    {
        await Fuzz.CheckAsync(
            "soap-random-bytes",
            2_000,
            random =>
            {
                var body = new byte[random.Next(0, 400)];
                random.NextBytes(body);
                if (random.Next(2) == 0 && body.Length > 8)
                {
                    "<?xml "u8.CopyTo(body);
                }

                var contentType = _contentTypes[random.Next(_contentTypes.Length)];
                return (ContentType: contentType, Body: body, Limit: (long)random.Next(0, 500));
            },
            input => "Content-Type " + Fuzz.Escape(input.ContentType) + ", body " + Fuzz.Escape(input.Body),
            input => ReadTwiceAsync("POST", input.ContentType, soapAction: null, input.Body, input.Limit));
    }

    private static long Limit(Random random) => random.Next(5) == 0 ? random.Next(0, 400) : _largeLimit;

    private static SoapStyle AnyStyle(Random random) => SoapStyle.Variants[random.Next(SoapStyle.Variants.Length)];

    private static int Length(SoapCase soap) => Encoding.UTF8.GetByteCount(SoapInputs.Render(soap, SoapStyle.Compact));

    private static bool IsWsaAction(HeaderChild child) =>
        child.LocalName == "Action" && child.Namespace is SoapInputs.Wsa2005 or SoapInputs.Wsa2004;

    private static async Task<SoapReadResult> ReadAsync(SoapCase soap, SoapStyle style, long limit)
    {
        var body = Encoding.UTF8.GetBytes(SoapInputs.Render(soap, style));
        return await ReadTwiceAsync(soap.Method, soap.ContentType, soap.SoapAction, body, limit);
    }

    // Reads twice from fresh streams: the answers must be the same, and no read may take more than limit + 1 bytes.
    private static async Task<SoapReadResult> ReadTwiceAsync(
        string method, string? contentType, string? soapAction, byte[] body, long limit)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var first = new CountingStream(body);
        var result = await SoapOperationReader.ReadAsync(
            method, contentType, soapAction, first, limit, cancellationToken);
        var second = new CountingStream(body);
        var again = await SoapOperationReader.ReadAsync(
            method, contentType, soapAction, second, limit, cancellationToken);

        Assert.True(first.BytesRead <= limit + 1, $"read {first.BytesRead} bytes with a limit of {limit}");
        Assert.Equal(first.BytesRead, second.BytesRead);
        Assert.Equal(
            (result.Outcome, result.Operation, result.ErrorCode), (again.Outcome, again.Operation, again.ErrorCode));
        return result;
    }

    // POL-6 written again: the action's last segment after '/' or '#', quotes and spaces removed, names the operation;
    // an action that is empty once they are removed names nothing.
    private static void AssertAgrees(string? action, string operation)
    {
        if (action is null)
        {
            return;
        }

        var value = action.Trim();
        if (value.Length >= 2 && value.StartsWith('"') && value.EndsWith('"'))
        {
            value = value[1..^1].Trim();
        }

        if (value.Length == 0)
        {
            return;
        }

        var segment = value.Split('/', '#')[^1];
        Assert.Equal(operation, segment);
    }
}
