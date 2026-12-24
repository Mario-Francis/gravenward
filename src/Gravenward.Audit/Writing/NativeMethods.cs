using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Gravenward.Audit.Writing;

// .NET opens no FileStream on a folder, so a folder is synced through libc, on Linux only. The path goes as
// NUL-terminated UTF-8 bytes, as the file system takes it. The audit lock is also taken through libc on Linux, because
// .NET's own flock reads only EWOULDBLOCK as a refusal (see AuditLock).
internal static partial class NativeMethods
{
    private const int _readOnly = 0;
    private const int _readWrite = 2;

    // O_CREAT is 0x40 on the architectures below.
    private const int _create = 0x40;

    // The lock file's mode when it is created: 0600, read and write for its owner only.
    private const int _ownerReadWrite = 0x180;

    // flock operations, the same on every Linux architecture.
    private const int _lockExclusive = 2;
    private const int _lockNonBlocking = 4;

    // Linux open flags. O_CLOEXEC is the same on the architectures below, but O_DIRECTORY is not: 0x10000 is
    // O_DIRECTORY on x86 and x64 and O_DIRECT on Arm, where O_DIRECTORY is 0x4000.
    private const int _closeOnExec = 0x80000;
    private const int _directoryX86 = 0x10000;
    private const int _directoryArm = 0x4000;

    private const int _interrupted = 4;
    private const int _maxTries = 5;

    // ENOENT and ENOTDIR: the file, or a folder on its path, is not there.
    private const int _notFound = 2;
    private const int _notDirectory = 20;

    // statx(2): AT_FDCWD, AT_EMPTY_PATH and STATX_INO, and the size of struct statx and the offsets of its stx_mask,
    // stx_ino, stx_dev_major and stx_dev_minor. Unlike struct stat these are the same on every Linux architecture, so
    // the fields are read at fixed offsets, in the machine's own byte order.
    private const int _currentDirectory = -100;
    private const int _emptyPath = 0x1000;
    private const uint _statxInode = 0x100;
    private const int _statxSize = 256;
    private const int _statxInodeOffset = 32;
    private const int _statxDeviceMajorOffset = 136;
    private const int _statxDeviceMinorOffset = 140;

    // Null where the flags are not known here: the folder is then not synced, rather than opened with guessed flags.
    private static readonly int? _openFlags = DirectoryOpenFlags();

    // O_RDWR | O_CREAT | O_CLOEXEC, or null where they are not known here: the lock is then taken through .NET.
    private static readonly int? _lockFileFlags = LockFileOpenFlags();

    public static bool CanSyncDirectory => _openFlags is not null;

    public static bool CanLockFile => _lockFileFlags is not null;

    /// <summary>
    /// Opens the folder, forces its entries to disk and closes it. Null when that worked; otherwise the step that failed
    /// and its errno. A call interrupted by a signal (EINTR) is made again, a few times at most.
    /// </summary>
    public static string? SyncDirectory(string path)
    {
        var flags = _openFlags ?? throw new PlatformNotSupportedException("The folder sync is not known for this system.");
        var bytes = Encoding.UTF8.GetBytes(path + "\0");
        var descriptor = CallWithRetry(() => Open(bytes, flags), out var errno);
        if (descriptor < 0)
        {
            return Failure("open", errno);
        }

        try
        {
            return CallWithRetry(() => Fsync(descriptor), out errno) < 0 ? Failure("fsync", errno) : null;
        }
        finally
        {
            // Never again on EINTR: Linux has released the descriptor by then.
            _ = Close(descriptor);
        }
    }

    /// <summary>
    /// Opens the lock file for reading and writing, creating it with mode 0600 (close-on-exec), and takes
    /// flock(LOCK_EX | LOCK_NB) on it. Returns the handle, which holds the lock until it is closed; or null with the
    /// step that failed ("open" or "flock") and its errno. A call interrupted by a signal (EINTR) is made again, a few
    /// times at most.
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static SafeFileHandle? OpenAndLock(string path, out string failedStep, out int errno)
    {
        ArgumentNullException.ThrowIfNull(path);
        var flags = _lockFileFlags
            ?? throw new PlatformNotSupportedException("The lock file's open flags are not known for this system.");
        var descriptor = CallWithRetry(() => OpenCreate(path, flags, _ownerReadWrite), out errno);
        if (descriptor < 0)
        {
            failedStep = "open";
            return null;
        }

        // Owned at once, so that every way out closes it; closing it also releases the lock.
        var handle = new SafeFileHandle(descriptor, ownsHandle: true);
        if (CallWithRetry(() => Flock(handle, _lockExclusive | _lockNonBlocking), out errno) < 0)
        {
            handle.Dispose();
            failedStep = "flock";
            return null;
        }

        failedStep = string.Empty;
        return handle;
    }

    /// <summary>
    /// The device and inode of the open file, by statx(2) with AT_EMPTY_PATH; null, with the errno, when they cannot be
    /// read, also when the file system gives no inode number. A call interrupted by a signal (EINTR) is made again, a
    /// few times at most.
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static unsafe FileIdentity? IdentityOf(SafeFileHandle handle, out int errno)
    {
        ArgumentNullException.ThrowIfNull(handle);
        byte* buffer = stackalloc byte[_statxSize];
        for (var tries = 1; ; tries++)
        {
            var result = StatxOfHandle(handle, string.Empty, _emptyPath, _statxInode, buffer);
            errno = result < 0 ? Marshal.GetLastPInvokeError() : 0;
            if (result >= 0 || errno != _interrupted || tries >= _maxTries)
            {
                return result < 0 ? null : ReadIdentity(new ReadOnlySpan<byte>(buffer, _statxSize));
            }
        }
    }

    /// <summary>
    /// The same for the file at the path, following a symbolic link. <paramref name="missing"/> is true when the file,
    /// or a folder on its path, is not there (ENOENT, ENOTDIR).
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static unsafe FileIdentity? IdentityOf(string path, out bool missing)
    {
        ArgumentNullException.ThrowIfNull(path);
        byte* buffer = stackalloc byte[_statxSize];
        for (var tries = 1; ; tries++)
        {
            var result = StatxOfPath(_currentDirectory, path, 0, _statxInode, buffer);
            var errno = result < 0 ? Marshal.GetLastPInvokeError() : 0;
            if (result >= 0 || errno != _interrupted || tries >= _maxTries)
            {
                missing = errno is _notFound or _notDirectory;
                return result < 0 ? null : ReadIdentity(new ReadOnlySpan<byte>(buffer, _statxSize));
            }
        }
    }

    // Null when stx_mask says that the inode number was not filled in.
    private static FileIdentity? ReadIdentity(ReadOnlySpan<byte> statx)
    {
        if ((MemoryMarshal.Read<uint>(statx) & _statxInode) == 0)
        {
            return null;
        }

        var major = MemoryMarshal.Read<uint>(statx[_statxDeviceMajorOffset..]);
        var minor = MemoryMarshal.Read<uint>(statx[_statxDeviceMinorOffset..]);
        return new FileIdentity(((ulong)major << 32) | minor, MemoryMarshal.Read<ulong>(statx[_statxInodeOffset..]));
    }

    private static int? LockFileOpenFlags()
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        return RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 or Architecture.X86 or Architecture.Arm64 or Architecture.Arm =>
                _readWrite | _create | _closeOnExec,
            _ => null,
        };
    }

    private static int? DirectoryOpenFlags()
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        int? directory = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 or Architecture.X86 => _directoryX86,
            Architecture.Arm64 or Architecture.Arm => _directoryArm,
            _ => null,
        };
        return directory is { } flag ? _readOnly | flag | _closeOnExec : null;
    }

    // errno is read at once, before any other call can change it; it is 0 when the call succeeded.
    private static int CallWithRetry(Func<int> call, out int errno)
    {
        for (var tries = 1; ; tries++)
        {
            var result = call();
            errno = result < 0 ? Marshal.GetLastPInvokeError() : 0;
            if (result >= 0 || errno != _interrupted || tries >= _maxTries)
            {
                return result;
            }
        }
    }

    private static string Failure(string step, int errno) =>
        string.Create(CultureInfo.InvariantCulture, $"{step} failed with errno {errno}");

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Open(byte[] path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Fsync(int descriptor);

    // open(2) takes the mode as a variadic argument, which Linux's calling conventions on these architectures pass as
    // they pass a fixed int.
    [LibraryImport("libc", EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int OpenCreate(string path, int flags, int mode);

    [LibraryImport("libc", EntryPoint = "flock", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int Flock(SafeFileHandle descriptor, int operation);

    // statx(2) of an open file (AT_EMPTY_PATH, with an empty path) and of a path. The descriptor goes as the handle,
    // as for flock.
    [LibraryImport("libc", EntryPoint = "statx", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe partial int StatxOfHandle(
        SafeFileHandle descriptor, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", EntryPoint = "statx", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe partial int StatxOfPath(int directory, string path, int flags, uint mask, byte* buffer);

    [DllImport("libc", EntryPoint = "close")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Close(int descriptor);
}
