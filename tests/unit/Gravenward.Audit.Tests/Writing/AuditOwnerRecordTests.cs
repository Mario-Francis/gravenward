using System.Text;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Writing;

// T21, section 7.5: the owner record's format, read and compared by raw bytes, and how it is created and written.
public sealed class AuditOwnerRecordTests : IDisposable
{
    private static readonly Guid _boot = Guid.Parse("8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f");
    private static readonly byte[] _threeBytes = [1, 2, 3];

    private readonly TestAuditFolder _folder = new();

    private string OwnerPath => _folder.PathOf(AuditFolder.OwnerFileName);

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void RecordIsOneLineOfFixedLength()
    {
        Assert.Equal("gravenward.owner", AuditFolder.OwnerFileName);

        var record = AuditOwnerRecord.Format(_boot, 42);

        Assert.Equal(
            "gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000042\n",
            Encoding.ASCII.GetString(record));
        Assert.Equal(AuditOwnerRecord.Length, record.Length);
        Assert.Equal(AuditOwnerRecord.Length, AuditOwnerRecord.Format(Guid.NewGuid(), long.MaxValue).Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => AuditOwnerRecord.Format(_boot, -1));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(7L)]
    [InlineData(long.MaxValue)]
    public void RecordIsReadAsItIsWritten(long counter)
    {
        Assert.True(AuditOwnerRecord.TryParse(AuditOwnerRecord.Format(_boot, counter), out var bootId, out var read));

        Assert.Equal(_boot, bootId);
        Assert.Equal(counter, read);
    }

    // Anything but a record as Format writes it is not one: a cut record, another case, another version, CRLF, more
    // bytes, a sign or a counter past long.MaxValue.
    [Theory]
    [InlineData("")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000042")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d")]
    [InlineData("gravenward-owner v1 boot_id=8D3C1F2E-5B6A-4C7D-9E8F-0A1B2C3D4E5F counter=0000000000000000042\n")]
    [InlineData("gravenward-owner v2 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000042\n")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=000000000000000042\r\n")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=0000000000000000042\n\n")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=+000000000000000042\n")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f counter=9999999999999999999\n")]
    [InlineData("gravenward-owner v1 boot_id={8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4} counter=0000000000000000042\n")]
    [InlineData("gravenward-owner v1 boot_id=8d3c1f2e-5b6a-4c7d-9e8f-0a1b2c3d4e5f countr=00000000000000000042\n")]
    public void AnythingElseIsNotARecord(string text)
    {
        Assert.False(AuditOwnerRecord.TryParse(Encoding.ASCII.GetBytes(text), out var bootId, out var counter));
        Assert.Equal(Guid.Empty, bootId);
        Assert.Equal(0L, counter);
    }

    [Fact]
    public void BytesOutsidePrintableAsciiAreNotARecord()
    {
        var record = AuditOwnerRecord.Format(_boot, 1);
        record[5] = 0xC3;

        Assert.False(AuditOwnerRecord.TryParse(record, out _, out _));
    }

    // Raw bytes as they are, so that a record cut by a write elsewhere compares as a change; a longer file is read a
    // little past a record's length only.
    [Fact]
    public void ReadGivesTheRawBytesOrNullWithoutAFile()
    {
        Assert.Null(AuditOwnerRecord.Read(OwnerPath));

        _folder.WriteBytes(AuditFolder.OwnerFileName, _threeBytes);
        Assert.Equal(_threeBytes, AuditOwnerRecord.Read(OwnerPath)!);

        _folder.WriteBytes(AuditFolder.OwnerFileName, new byte[10_000]);
        Assert.Equal(4097, AuditOwnerRecord.Read(OwnerPath)!.Length);

        Assert.Throws<DirectoryNotFoundException>(
            () => AuditOwnerRecord.Read(_folder.PathOf(Path.Combine("missing", AuditFolder.OwnerFileName))));
    }

    // Only one creator succeeds; it forces the folder to disk, as for every file the writer creates. Outside Windows
    // the file is the owner's alone (0600), as the lock file is.
    [Fact]
    public void CreateSucceedsOnceAndSyncsTheFolder()
    {
        var synced = new List<string>();
        var first = AuditOwnerRecord.Format(_boot, 0);

        Assert.True(AuditOwnerRecord.TryCreate(_folder.Root, OwnerPath, first, synced.Add));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(OwnerPath));
        }

        var other = AuditOwnerRecord.Format(Guid.NewGuid(), 0);
        Assert.False(AuditOwnerRecord.TryCreate(_folder.Root, OwnerPath, other, synced.Add));

        Assert.Equal(first, _folder.ReadBytes(AuditFolder.OwnerFileName));
        Assert.Equal(_folder.Root, Assert.Single(synced));
        Assert.Throws<DirectoryNotFoundException>(() => AuditOwnerRecord.TryCreate(
            _folder.PathOf("missing"),
            _folder.PathOf(Path.Combine("missing", AuditFolder.OwnerFileName)),
            first,
            synced.Add));
    }

    // In place: whatever the file held, even more bytes, it then holds the record alone. A file that is gone is never
    // created again here.
    [Fact]
    public void WriteReplacesTheFileInPlace()
    {
        _folder.WriteBytes(AuditFolder.OwnerFileName, Encoding.ASCII.GetBytes(new string('x', 500)));
        var record = AuditOwnerRecord.Format(_boot, 3);

        AuditOwnerRecord.Write(OwnerPath, record);
        Assert.Equal(record, _folder.ReadBytes(AuditFolder.OwnerFileName));

        var next = AuditOwnerRecord.Format(_boot, 4);
        AuditOwnerRecord.Write(OwnerPath, next);
        Assert.Equal(next, _folder.ReadBytes(AuditFolder.OwnerFileName));

        _folder.Delete(AuditFolder.OwnerFileName);
        Assert.Throws<FileNotFoundException>(() => AuditOwnerRecord.Write(OwnerPath, record));
        Assert.False(File.Exists(OwnerPath));
    }
}
