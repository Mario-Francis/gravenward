using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace Gravenward.Audit.Writing;

// .NET opens no FileStream on a folder, so a folder is synced through libc, on Linux only. The path goes as
// NUL-terminated UTF-8 bytes, as the file system takes it.
internal static class NativeMethods
{
    private const int _readOnly = 0;

    // Linux open flags. O_CLOEXEC is the same on the architectures below, but O_DIRECTORY is not: 0x10000 is
    // O_DIRECTORY on x86 and x64 and O_DIRECT on Arm, where O_DIRECTORY is 0x4000.
    private const int _closeOnExec = 0x80000;
    private const int _directoryX86 = 0x10000;
    private const int _directoryArm = 0x4000;

    private const int _interrupted = 4;
    private const int _maxTries = 5;

    // Null where the flags are not known here: the folder is then not synced, rather than opened with guessed flags.
    private static readonly int? _openFlags = DirectoryOpenFlags();

    public static bool CanSyncDirectory => _openFlags is not null;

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

    [DllImport("libc", EntryPoint = "close")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Close(int descriptor);
}
