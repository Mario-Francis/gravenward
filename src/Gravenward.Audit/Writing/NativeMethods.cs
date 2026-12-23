using System.Runtime.InteropServices;
using System.Text;

namespace Gravenward.Audit.Writing;

// .NET opens no FileStream on a folder, so a folder is synced through libc (Linux and macOS only). The path goes as
// NUL-terminated UTF-8 bytes, as the file system takes it.
internal static class NativeMethods
{
    private const int _readOnly = 0;

    /// <summary>Opens the folder, forces its entries to disk and closes it; false when a step failed.</summary>
    public static bool TrySyncDirectory(string path)
    {
        var descriptor = Open(Encoding.UTF8.GetBytes(path + "\0"), _readOnly);
        if (descriptor < 0)
        {
            return false;
        }

        try
        {
            return Fsync(descriptor) == 0;
        }
        finally
        {
            _ = Close(descriptor);
        }
    }

    [DllImport("libc", EntryPoint = "open")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Open(byte[] path, int flags);

    [DllImport("libc", EntryPoint = "fsync")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Fsync(int descriptor);

    [DllImport("libc", EntryPoint = "close")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Close(int descriptor);
}
