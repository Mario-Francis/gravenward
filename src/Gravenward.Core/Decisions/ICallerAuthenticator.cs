namespace Gravenward.Core.Decisions;

public interface ICallerAuthenticator
{
    Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken);
}
