namespace Ma.Vpn.Desktop;

// Authorization and engine liveness are necessary, never sufficient.
// Only a fresh, complete data-path observation can mark traffic verified.
// Monotonic data-path cadence is independent of the authorization timer.
internal sealed class ManagedTransportHealth(TimeProvider? clock=null)
{
    private readonly TimeProvider time=clock??TimeProvider.System;
    internal const int FreshnessSeconds=20, MaxProbeSeconds=10, TickSeconds=1, ReservedJitterSeconds=3;
    internal const int IpcMarginMilliseconds=250;
    internal const int AuthorizationBudgetSeconds=FreshnessSeconds-MaxProbeSeconds;
    internal bool RenewalAtRisk(TimeSpan remaining)=>
        Due&&remaining>TimeSpan.Zero&&remaining<=TimeSpan.FromSeconds(MaxProbeSeconds+AuthorizationBudgetSeconds+TickSeconds)
            +TimeSpan.FromMilliseconds(IpcMarginMilliseconds);
    // Reserve enough time for a complete maximum-length observation,
    // a scheduler tick and a bounded dispatcher delay.
    internal const int StableDueSeconds=FreshnessSeconds-MaxProbeSeconds-TickSeconds-ReservedJitterSeconds-(IpcMarginMilliseconds+999)/1000;
    internal const int InitialDueSeconds=StableDueSeconds-2;
    private readonly object gate=new();
    private long? verifiedAt,since;
    private int generation,stable;
    private bool checking,monitorDeferred;
    internal void DeferMonitor(){lock(gate)monitorDeferred=checking;}
    internal bool TakeDeferredMonitor()
    {
        lock(gate)
        {
            bool pending=monitorDeferred;
            monitorDeferred=false;
            return pending;
        }
    }
    private string? failure;
    public string? Failure {get{lock(gate)return failure;}}
    public bool Recent {get{lock(gate)return verifiedAt is long stamp&&time.GetElapsedTime(stamp)<=TimeSpan.FromSeconds(FreshnessSeconds);}}
    public bool Due {get{lock(gate)return verifiedAt is not long stamp||time.GetElapsedTime(stamp)>=TimeSpan.FromSeconds(stable>=3?StableDueSeconds:InitialDueSeconds);}}
    public TimeSpan? Duration {get{lock(gate)return since is long stamp?time.GetElapsedTime(stamp):null;}}
    public void Clear(){lock(gate){generation++;verifiedAt=since=null;stable=0;failure=null;monitorDeferred=false;}}
    private static string Describe(EndpointObservation? result)
    {
        if(result is null||result.Stages[0]=="not-verified")return "Traffic verification timed out or was unavailable.";
        var stages=result.Stages;
        if(stages[0]=="fail")return "Tunnel transport unavailable.";
        if(stages[1]=="fail")return "Strict hybrid handshake failed.";
        if(stages[2]=="fail")return "Tunnel DNS verification failed.";
        if(stages[3]=="fail")return "Tunnel HTTPS verification failed.";
        return "Traffic verification incomplete.";
    }
    public async Task<bool> VerifyAsync(Func<bool> running,Func<bool> stopping,Func<CancellationToken,Task<EndpointObservation?>> probe,CancellationToken token)
    {
        int exact;
        lock(gate)
        {
            if(checking)return false;
            if(!running()||stopping()||token.IsCancellationRequested){Clear();return false;}
            checking=true;monitorDeferred=false;exact=generation;
        }
        EndpointObservation? result=null;
        bool passed=false;
        long started=time.GetTimestamp();
        try
        {
            result=await probe(token);
            if(time.GetElapsedTime(started)>=TimeSpan.FromMilliseconds(MaxProbeSeconds*1000+IpcMarginMilliseconds))result=null;
            passed=result?.AllPassed==true;
        }
        catch(Exception){passed=false;}
        finally
        {
            lock(gate)
            {
                checking=false;
                if(!passed||!running()||stopping()||token.IsCancellationRequested||generation!=exact)
                {verifiedAt=since=null;stable=0;failure=generation==exact?Describe(result):null;passed=false;}
                else{verifiedAt=time.GetTimestamp();since??=verifiedAt;stable=Math.Min(3,stable+1);failure=null;}
            }
        }
        // A successful result here has passed the same running/lease,
        // generation, cancellation and all-stage checks used by the UI.
        ManagedDeviceSession.Diagnostic(passed?"transport verified":result is null||result.Stages[0]=="not-verified"?"transport observation unavailable":
            result.Stages[0]=="fail"?"transport stage failed":result.Stages[1]=="fail"?"hybrid stage failed":
            result.Stages[2]=="fail"?"dns stage failed":result.Stages[3]=="fail"?"https stage failed":"transport observation not accepted");
        return passed;
    }
}
