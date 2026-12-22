using Gravenward.Core.Decisions;

namespace Gravenward.Core.Tests.Decisions;

internal sealed class FakeAuthenticator : ICallerAuthenticator
{
    private readonly Func<AuthenticationResult> _result;

    public FakeAuthenticator(Func<AuthenticationResult> result)
    {
        _result = result;
    }

    public int Calls { get; private set; }

    public static FakeAuthenticator Returning(Caller caller) => new(() => AuthenticationResult.Success(caller));

    public static FakeAuthenticator Failing(string reason) => new(() => AuthenticationResult.Failure(reason));

    public Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken)
    {
        Calls++;
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(_result());
    }
}
