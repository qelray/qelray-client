namespace Ma.Vpn.Desktop;

// UI-thread lifecycle state. A close request survives any outstanding
// operation; one cleanup owner may finish it, and failure leaves it pending.
internal sealed class ManagedShutdownIntent
{
    internal bool Requested {get;private set;}
    internal bool Closing {get;private set;}
    internal bool Cleaning {get;private set;}
    internal void Request(bool close=false){Requested=true;Closing|=close;}
    internal bool TryBegin(bool busy)
    {
        if(!Requested||busy||Cleaning)return false;
        Cleaning=true;return true;
    }
    internal bool Finish(bool clean)
    {
        if(!Cleaning)return false;
        Cleaning=false;
        if(!clean)return false;
        Requested=false;
        return Closing;
    }
}
