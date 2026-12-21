using System.Collections.Concurrent;
using System.Globalization;

namespace LegacyPermits;

internal sealed record Permit(string PermitId, string ApplicantName, string Address, string PermitType, string Status);

// Thread-safe in-memory store, seeded with obviously fake permits. Nothing is saved to disk.
internal sealed class PermitStore
{
    // Stops a long-running demo from growing without bound.
    public const int MaxPermits = 10_000;

    private readonly ConcurrentDictionary<string, Permit> _permits = new(StringComparer.Ordinal);
    private int _lastNumber = 1003;

    public PermitStore()
    {
        Seed("P-1001", "Test Applicant One", "100 Example Street", "Building", "Approved");
        Seed("P-1002", "Test Applicant Two", "200 Example Street", "Electrical", "Submitted");
        Seed("P-1003", "Test Applicant Three", "300 Example Street", "Plumbing", "UnderReview");
    }

    // Returns null when the store is full.
    public Permit? TryAdd(string applicantName, string address, string permitType)
    {
        if (_permits.Count >= MaxPermits)
        {
            return null;
        }

        var number = Interlocked.Increment(ref _lastNumber);
        var permitId = "P-" + number.ToString(CultureInfo.InvariantCulture);
        var permit = new Permit(permitId, applicantName, address, permitType, "Submitted");
        _permits[permitId] = permit;
        return permit;
    }

    public Permit? Find(string permitId) => _permits.TryGetValue(permitId, out var permit) ? permit : null;

    public Permit[] GetAll() => _permits.Values.OrderBy(permit => permit.PermitId, StringComparer.Ordinal).ToArray();

    public bool Remove(string permitId) => _permits.TryRemove(permitId, out _);

    private void Seed(string permitId, string applicantName, string address, string permitType, string status) =>
        _permits[permitId] = new Permit(permitId, applicantName, address, permitType, status);
}
