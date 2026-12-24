namespace Gravenward.Audit.Writing;

/// <summary>
/// Which file a path or an open file is, on Linux: its device and inode number, as statx(2) gives them. Two equal
/// identities are one file; a file renamed keeps its identity, and a file created in its place has another.
/// </summary>
internal readonly record struct FileIdentity(ulong Device, ulong Inode);
