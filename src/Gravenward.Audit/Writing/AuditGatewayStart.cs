namespace Gravenward.Audit.Writing;

/// <summary>
/// What every <c>gateway_start</c> entry records (AUD-5, OPS-5, IDN-12): the build, the SHA-256 of the policy file as
/// loaded, and whether <c>GRAVENWARD_ALLOW_HTTP_ISSUERS</c> is true.
/// </summary>
public sealed class AuditGatewayStart
{
    public AuditGatewayStart(string version, string commit, string buildDate, string policyHash, bool allowHttpIssuers)
    {
        ArgumentNullException.ThrowIfNull(version);
        ArgumentNullException.ThrowIfNull(commit);
        ArgumentNullException.ThrowIfNull(buildDate);
        ArgumentNullException.ThrowIfNull(policyHash);
        Version = version;
        Commit = commit;
        BuildDate = buildDate;
        PolicyHash = policyHash;
        AllowHttpIssuers = allowHttpIssuers;
    }

    public string Version { get; }

    public string Commit { get; }

    public string BuildDate { get; }

    /// <summary>Lowercase hex SHA-256 of the policy file bytes.</summary>
    public string PolicyHash { get; }

    /// <summary>Recorded as <c>allow_http_issuers: true</c> only when true; otherwise the member is left out.</summary>
    public bool AllowHttpIssuers { get; }
}
