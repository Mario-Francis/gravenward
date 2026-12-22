using System.Text;
using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Decisions;

// NFR-2: an internal error anywhere in the decision ends in a deny.
public sealed class FaultInjectionTests
{
    private const string _policy = """
        version: 1
        routes:
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://permits:8080
            protocol: soap
            rules:
              - id: permits-get
                effect: allow
                soap_operation: [GetPermit]
                require: { roles: [Reader] }
          - id: open
            match:
              path_prefix: /open
            upstream: http://open:8080
            protocol: http
            rules:
              - id: open-get
                effect: allow
                methods: [GET]
                public: true
        """;

    [Fact]
    public async Task EveryStageRunsInOrderForAnAllowedSoapRequest()
    {
        var stages = new List<DecisionStage>();
        var engine = new DecisionEngine(LoadPolicy(_policy), stages.Add);

        var decision = await DecideSoapAsync(engine, FakeAuthenticator.Returning(User(roles: "Reader")), Envelope11(GetPermit));

        AssertAllowed("permits-get", decision);
        Assert.Equal("Route Path Soap Public Authenticate Rules", string.Join(' ', stages));
    }

    [Theory]
    [InlineData(nameof(DecisionStage.Route))]
    [InlineData(nameof(DecisionStage.Path))]
    [InlineData(nameof(DecisionStage.Soap))]
    [InlineData(nameof(DecisionStage.Public))]
    [InlineData(nameof(DecisionStage.Authenticate))]
    [InlineData(nameof(DecisionStage.Rules))]
    public async Task FaultAtAnyStageIsInternalError(string stageName)
    {
        var stage = Enum.Parse<DecisionStage>(stageName);
        var engine = new DecisionEngine(LoadPolicy(_policy), FailAt(stage));

        var decision = await DecideSoapAsync(engine, FakeAuthenticator.Returning(User(roles: "Reader")), Envelope11(GetPermit));

        AssertDenied("internal_error", 503, decision);
        Assert.Null(decision.Rule);
        Assert.Equal(stage == DecisionStage.Route ? null : "permits", decision.Route?.Id);
    }

    [Theory]
    [InlineData(nameof(DecisionStage.Route))]
    [InlineData(nameof(DecisionStage.Path))]
    [InlineData(nameof(DecisionStage.Public))]
    public async Task FaultBeforeAPublicAllowIsInternalError(string stageName)
    {
        var engine = new DecisionEngine(LoadPolicy(_policy), FailAt(Enum.Parse<DecisionStage>(stageName)));

        var decision = await DecideAsync(engine, Http("GET", "/open/status"), FakeAuthenticator.Failing("missing_token"));

        AssertDenied("internal_error", 503, decision);
        Assert.Null(decision.Caller);
    }

    [Fact]
    public async Task ThrowingAuthenticatorIsInternalError()
    {
        var authenticator = new FakeAuthenticator(() => throw new InvalidOperationException("injected"));

        var decision = await DecideSoapAsync(Engine(_policy), authenticator, Envelope11(GetPermit));

        AssertDenied("internal_error", 503, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Equal("GetPermit", decision.Operation);
        Assert.Null(decision.Caller);
        Assert.Null(decision.Rule);
    }

    [Fact]
    public async Task AuthenticatorReturningNullIsInternalError()
    {
        var authenticator = new FakeAuthenticator(() => null!);

        var decision = await DecideSoapAsync(Engine(_policy), authenticator, Envelope11(GetPermit));

        AssertDenied("internal_error", 503, decision);
    }

    // A cancellation that is not the caller's is an internal error, not a reason to stop without a decision.
    [Fact]
    public async Task ForeignCancellationIsInternalError()
    {
        var authenticator = new FakeAuthenticator(() => throw new OperationCanceledException("injected"));

        var decision = await DecideSoapAsync(Engine(_policy), authenticator, Envelope11(GetPermit));

        AssertDenied("internal_error", 503, decision);
    }

    [Fact]
    public async Task FailingBodyStreamIsInternalError()
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            ContentType = Soap11ContentType,
            Body = body,
        };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertDenied("internal_error", 503, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Null(decision.Operation);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task CancelledBeforeTheSoapReadPropagates()
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        await cancellation.CancelAsync();
        await using var body = new MemoryStream(Encoding.UTF8.GetBytes(Envelope11(GetPermit)));
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            ContentType = Soap11ContentType,
            Body = body,
        };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Engine(_policy).DecideAsync(request, authenticator, cancellation.Token));
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task CancellationDuringAuthenticationPropagates()
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        await cancellation.CancelAsync();
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Engine(_policy).DecideAsync(Http("POST", "/open/status"), authenticator, cancellation.Token));
        Assert.Equal(1, authenticator.Calls);
    }

    private static Action<DecisionStage> FailAt(DecisionStage failing) => stage =>
    {
        if (stage == failing)
        {
            throw new InvalidOperationException("injected");
        }
    };
}
