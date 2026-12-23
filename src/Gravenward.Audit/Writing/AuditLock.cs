namespace Gravenward.Audit.Writing;

// AUD-13: an exclusive lock on gravenward.lock. On Unix, .NET takes FileShare.None as flock(LOCK_EX | LOCK_NB), which
// is held per open file, so a second open is refused in the same process too. On Windows it is a sharing violation.
internal static class AuditLock
{
    // EWOULDBLOCK: 11 on Linux, 35 on macOS and the BSDs. .NET reports a refused flock with the raw errno as HResult.
    private const int _linuxWouldBlock = 11;
    private const int _bsdWouldBlock = 35;

    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION, in the low word of the HResult.
    private const int _windowsSharingViolation = 32;
    private const int _windowsLockViolation = 33;

    public static FileStream Open(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.OpenOrCreate,
        Access = FileAccess.ReadWrite,
        Share = FileShare.None,
        BufferSize = 0,
    });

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
}
