namespace Ma.Vpn.Desktop;

internal sealed class ProxyWorkQueue
{
    private bool monitorPending;
    internal bool Changing {get;private set;}
    internal bool RestorePending {get;private set;}
    internal void RequestRestore()=>RestorePending=true;
    internal bool TakeRestore(bool busy,bool stopping)
    {
        if(stopping)RestorePending=false;
        if(!RestorePending||busy)return false;
        RestorePending=false;
        return true;
    }
    internal void BeginChange()=>Changing=true;
    internal void MonitorTick()=>monitorPending|=Changing;
    internal bool EndChange()
    {
        bool pending=monitorPending;
        Changing=monitorPending=false;
        return pending;
    }
}

// Pure user-intent gate. Startup or background failure never constitutes
// authorization to restore ordinary connectivity. Only the explicit
// recovery entry point can clear a recovery-required state.
internal sealed class SystemProxyLifecycle
{
    private enum Phase { Uninspected, Ready, Applied, Paused, Recovery }
    private Phase phase=Phase.Uninspected;
    private bool forwardingContained=true;
    internal bool RequiresRecovery=>phase is Phase.Uninspected or Phase.Recovery;
    internal bool CanEnable=>phase==Phase.Ready;
    internal bool Active=>phase==Phase.Applied;
    internal bool Paused=>phase==Phase.Paused;
    internal bool RecordStartupReservation(bool verified)
    {
        phase=phase==Phase.Uninspected&&verified?Phase.Paused:Phase.Recovery;
        return Paused;
    }
    internal bool RecordPause(bool confirmed)
    {
        forwardingContained=confirmed;
        phase=Active&&confirmed?Phase.Paused:Phase.Recovery;
        return Paused;
    }
    internal bool RecordResume(bool verified)
    {
        forwardingContained=false;
        phase=Paused&&verified?Phase.Applied:Phase.Recovery;
        return Active;
    }
    internal bool ForwardingStopUnconfirmed=>phase==Phase.Recovery&&!forwardingContained;

    internal void RecordInspection(bool readable,bool outstanding)
    {
        // Inspection is only a startup classification, never a way
        // to clear an existing ambiguity after a failure.
        if(phase==Phase.Uninspected)
            phase=readable&&!outstanding?Phase.Ready:Phase.Recovery;
        else if(!readable||outstanding)phase=Phase.Recovery;
    }
    internal void MarkApplied()
    {
        if(phase!=Phase.Ready)throw new InvalidOperationException("Proxy recovery must be resolved first.");
        phase=Phase.Applied;forwardingContained=false;
    }
    // OS/app shutdown and unknown programmatic closes are not an
    // acknowledgement to restore ordinary traffic.
    internal static bool ExplicitRestoreOnClose(bool closeButton,bool programmatic,bool knownUserWindowClose)
        =>closeButton||(!programmatic&&knownUserWindowClose);

    internal void RequireRecovery()=>phase=Phase.Recovery;
    internal void RecordContainment(bool confirmed)=>forwardingContained=confirmed;
    internal void RecordExplicitRestore(bool verified)
    {
        forwardingContained=verified;
        phase=verified?Phase.Ready:Phase.Recovery;
    }
}
