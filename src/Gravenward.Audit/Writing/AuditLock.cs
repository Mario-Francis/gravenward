using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gravenward.Audit.Writing;

// AUD-13: an exclusive lock on gravenward.lock, held per open file, so that a second open is refused in the same
// process too (the writer's own check relies on that).
//
// On Linux the lock file is opened and locked through libc: open(O_RDWR | O_CREAT | O_CLOEXEC, 0600), then
// flock(LOCK_EX | LOCK_NB). .NET's FileShare.None takes the same flock but reads only EWOULDBLOCK as a refusal and
// ignores every other errno, leaving the file open and unlocked. A cifs mount (Azure Files over SMB) refuses a lock
// held elsewhere with EACCES, so there the writer's check got a second open, and the writer, failing closed, never
// started.
// Here EWOULDBLOCK and EACCES both mean the lock is held elsewhere, and any other errno fails the open, which is never
// taken as the lock: the writer stays not ready and tries again (section 7.5).
//
// Elsewhere it is .NET's FileShare.None as before: flock(LOCK_EX | LOCK_NB) on macOS, a sharing violation on Windows.
internal static class AuditLock
{
    // EWOULDBLOCK (EAGAIN): 11 on Linux, 35 on macOS and the BSDs. .NET reports a refused flock with the raw errno as
    // HResult, and a lock held elsewhere on Linux is reported here the same way.
    private const int _linuxWouldBlock = 11;
    private const int _bsdWouldBlock = 35;

    // EACCES on Linux: how cifs refuses a lock held elsewhere.
    private const int _linuxAccessDenied = 13;

    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION, in the low word of the HResult.
    private const int _windowsSharingViolation = 32;
    private const int _windowsLockViolation = 33;

    public static FileStream Open(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return OperatingSystem.IsLinux() && NativeMethods.CanLockFile ? OpenOnLinux(path) : OpenWithDotNet(path);
    }

    /// <summary>True when the open failed only because another holder has the lock.</summary>
    public static bool IsHeldElsewhere(IOException exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        // Subclasses such as FileNotFoundException are other problems.
        if (exception.GetType() != typeof(IOException))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            return (exception.HResult & 0xFFFF) is _windowsSharingViolation or _windowsLockViolation;
        }

        return exception.HResult == (OperatingSystem.IsLinux() ? _linuxWouldBlock : _bsdWouldBlock);
    }

    /// <summary>
    /// Whether a refused flock on Linux means that the lock is held elsewhere: EWOULDBLOCK (on a local file system) or
    /// EACCES (on cifs). Any other errno, such as EIO, ENOLCK or EBADF, is a failure, and the lock is not taken.
    /// </summary>
    internal static bool FlockRefusalIsHeld(int errno) => errno is _linuxWouldBlock or _linuxAccessDenied;

    /// <summary>
    /// The exception for a refused flock on Linux: one that <see cref="IsHeldElsewhere"/> reads as held elsewhere for
    /// EWOULDBLOCK and EACCES, and for any other errno a failure that names it.
    /// </summary>
    internal static IOException FlockRefused(int errno) =>
        FlockRefusalIsHeld(errno)
            ? new IOException(Describe("the audit lock is held elsewhere: flock", errno), _linuxWouldBlock)
            : new IOException(Describe("flock", errno) + "; the audit lock was not taken");

    /// <summary>
    /// Section 7.5: the device and inode of the open lock file, on Linux; null elsewhere, or where they cannot be read
    /// (no statx, or a file system that gives no inode number).
    /// </summary>
    internal static FileIdentity? IdentityOf(FileStream lockFile)
    {
        ArgumentNullException.ThrowIfNull(lockFile);
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            return NativeMethods.IdentityOf(lockFile.SafeFileHandle, out _);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ObjectDisposedException)
        {
            return null;
        }
    }

    /// <summary>
    /// The same for the file at the path. <paramref name="missing"/> is true only when the file, or a folder on its
    /// path, is not there; any other failure gives null with it false.
    /// </summary>
    internal static FileIdentity? IdentityOf(string path, out bool missing)
    {
        ArgumentNullException.ThrowIfNull(path);
        missing = false;
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            return NativeMethods.IdentityOf(path, out missing);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
    }

    [SupportedOSPlatform("linux")]
    private static FileStream OpenOnLinux(string path)
    {
        // As FileStream does, so that a relative path means what it meant before.
        var handle = NativeMethods.OpenAndLock(Path.GetFullPath(path), out var failedStep, out var errno);
        if (handle is null)
        {
            // A failed open is never a lock held elsewhere, whatever its errno.
            throw failedStep == "flock" ? FlockRefused(errno) : new IOException(Describe(failedStep, errno));
        }

        try
        {
            return new FileStream(handle, FileAccess.ReadWrite, bufferSize: 0);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static FileStream OpenWithDotNet(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.OpenOrCreate,
        Access = FileAccess.ReadWrite,
        Share = FileShare.None,
        BufferSize = 0,
    });

    // The step and the errno only, never the path: the writer adds that itself.
    private static string Describe(string step, int errno) =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"{step} failed with errno {errno} ({Marshal.GetPInvokeErrorMessage(errno)})");
}
