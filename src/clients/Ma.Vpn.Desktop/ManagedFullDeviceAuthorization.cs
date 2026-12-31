namespace Ma.Vpn.Desktop;

// Connection coordination for the separately authenticated full-device
// service. The UI never obtains a lease profile. A lease acknowledgement
// proves authorization only, not current traffic health or a released guard.
// The caller supplies a verified SCM/IPC transport and explicit service-stop
// operation; selected-app fallback is intentionally not an option.
internal sealed class ManagedFullDeviceAuthorization(
    Func<string,CancellationToken,Task<ManagedFullDeviceAuthorization.Reply?>> exchange,
    Func<CancellationToken,Task<bool>> stopService)
{
    internal const string ServiceName="MaVPNFullDeviceCandidate";
    internal const string PipeName="MaVPN.Controller.full-device-v1";
    internal sealed record Reply(string Connection,string? Region);
    internal enum State { AwaitingAssignment, AwaitingLease, LeaseAccepted, AwaitingRenewal, StopUnconfirmed, Stopped }
    internal sealed record Snapshot(State Authorization,string? Region);
    private readonly SemaphoreSlim serial=new(1,1);
    private readonly CancellationTokenSource lifetime=new();
    private string? assigned;
    private bool accepted, cleanupConfirmed;
    private int stopRequested;

    internal async Task<Snapshot> PollAsync(CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            if(Volatile.Read(ref stopRequested)!=0)return StopSnapshot();
            using var work=CancellationTokenSource.CreateLinkedTokenSource(token,lifetime.Token);
            try
            {
                var response=await exchange("status",work.Token);
                work.Token.ThrowIfCancellationRequested();
                if(response?.Connection=="unavailable" && response.Region is null)
                    return await FailAsync();
                if(response is not {Connection:"ready" or "pending",Region:{Length:2} region}||
                   region.Any(c=>c is <'A' or >'Z')||
                   (assigned is not null && assigned!=region))
                    return await FailAsync();
                assigned=region;
                if(response.Connection=="pending")
                    return new(accepted?State.AwaitingRenewal:State.AwaitingLease,assigned);
                var lease=await exchange("lease",work.Token);
                work.Token.ThrowIfCancellationRequested();
                if(lease is not {Connection:"lease-accepted"}||lease.Region!=assigned||
                   Volatile.Read(ref stopRequested)!=0)
                    return await FailAsync();
                accepted=true;
                return new(State.LeaseAccepted,assigned);
            }
            catch(Exception)
            {
                // Transport loss, cancellation or malformed response ends
                // this authorization session. Do not retry with a local
                // profile or let a late response restore it.
                return await FailAsync();
            }
        }
        finally{serial.Release();}
    }

    private void RequestStop()
    {
        if(Interlocked.Exchange(ref stopRequested,1)==0)lifetime.Cancel();
    }

    internal async Task<Snapshot> StopAsync(CancellationToken token)
    {
        RequestStop();
        await serial.WaitAsync(token);
        try{return await CompleteStopAsync();}
        finally{serial.Release();}
    }

    private Task<Snapshot> FailAsync()
    {
        RequestStop();
        return CompleteStopAsync();
    }

    private async Task<Snapshot> CompleteStopAsync()
    {
        // Cleanup is independent of request cancellation. Only positive
        // confirmation from the verified service-stop operation can clear
        // the pending state; the separate guard recovery is not inferred.
        if(!cleanupConfirmed)
        {
            try
            {
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                cleanupConfirmed=await stopService(deadline.Token);
            }
            catch(Exception){cleanupConfirmed=false;}
        }
        return StopSnapshot();
    }
    private Snapshot StopSnapshot()=>new(cleanupConfirmed?State.Stopped:State.StopUnconfirmed,null);
}
