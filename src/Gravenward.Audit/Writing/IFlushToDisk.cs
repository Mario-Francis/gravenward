namespace Gravenward.Audit.Writing;

// A log stream from the OpenLog test seam that is not a FileStream forces its bytes to disk through this.
internal interface IFlushToDisk
{
    void FlushToDisk();
}
