using System.Collections.Concurrent;
using System.Globalization;

namespace LegacyRecords;

// Thread-safe in-memory store, registered as a singleton. Seeded with obviously fake records.
internal sealed class RecordStore
{
    private readonly ConcurrentDictionary<string, MemberRecord> _records = new(StringComparer.Ordinal);
    private int _lastNumber = 2000;

    public RecordStore()
    {
        Add("Test Member One", "member");
        Add("Test Member Two", "member");
        Add("Test Household Three", "household");
    }

    public MemberRecord[] List() => _records.Values.OrderBy(r => r.Id, StringComparer.Ordinal).ToArray();

    public MemberRecord? Find(string id) => _records.TryGetValue(id, out var record) ? record : null;

    public MemberRecord Add(string name, string type)
    {
        var number = Interlocked.Increment(ref _lastNumber);
        var record = new MemberRecord("R-" + number.ToString(CultureInfo.InvariantCulture), name, type);
        _records[record.Id] = record;
        return record;
    }

    public bool Remove(string id) => _records.TryRemove(id, out _);
}
