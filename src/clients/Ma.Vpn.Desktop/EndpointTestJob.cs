namespace Ma.Vpn.Desktop;

// Dedicated client workflow only. Discovery cannot acquire/renew a lease,
// start an engine, or change routing. The supplied runner must already own
// the exact lease; every observed stage remains unverified until accepted.
internal sealed class EndpointTestJob
{
    internal enum Outcome { Waiting, Attempted, NoPermit, Unverified, ReportedFailure, Reported, Refused }
    internal sealed record Result(Outcome Outcome,int Recorded);
    // Dedicated mode never performs an ordinary health probe before or after
    // test evidence. A valid lease can wait for controller stage reconciliation,
    // but no failed, refused or incomplete attempted observation is retried.
    internal static async Task<bool> VerifyTrafficAsync(bool dedicated,
        Func<CancellationToken,Task<bool>> ordinaryHealth,
        Func<CancellationToken,Task<Result?>> dedicatedJob,CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if(!dedicated)return await ordinaryHealth(token);
        var result=await dedicatedJob(token);
        token.ThrowIfCancellationRequested();
        return result is null || result.Outcome is Outcome.Waiting or Outcome.Attempted or Outcome.NoPermit or Outcome.Reported;
    }

    private readonly SemaphoreSlim serial=new(1,1);
    private readonly HashSet<Guid> attempted=[];

    internal async Task<Result> RunAsync(Guid leaseId,Func<Guid,bool> stillCurrent,
        Func<CancellationToken,Task<ManagedDeviceSession.EndpointTestOffer?>> poll,
        Func<ManagedDeviceSession.EndpointTestOffer,Guid,CancellationToken,Task<ManagedDeviceSession.EndpointProbePermit?>> permit,
        Func<ManagedDeviceSession.EndpointProbePermit,CancellationToken,Task<EndpointObservation?>> observe,
        Func<ManagedDeviceSession.EndpointProbePermit,Guid,int,bool,CancellationToken,Task<bool>> report,
        CancellationToken token)
    {
        if(leaseId==Guid.Empty||!stillCurrent(leaseId))return new(Outcome.Waiting,0);
        await serial.WaitAsync(token);
        try
        {
            if(!stillCurrent(leaseId))return new(Outcome.Waiting,0);
            var offer=await poll(token);
            if(offer is null||offer.Id==Guid.Empty||offer.NextStage is <4 or >7||offer.Expires<=DateTimeOffset.UtcNow)return new(Outcome.Waiting,0);
            // Do not repeatedly generate test traffic after an accepted permit,
            // even if the response or a subsequent evidence submission is lost.
            if(attempted.Contains(offer.Id)||attempted.Count>=128)return new(Outcome.Attempted,0);
            if(!stillCurrent(leaseId))return new(Outcome.Waiting,0);
            var grant=await permit(offer,leaseId,token);
            if(grant is null||grant.TestId!=offer.Id||grant.LeaseId!=leaseId||grant.NextStage!=offer.NextStage||
                grant.Expires>offer.Expires||grant.Expires<=DateTimeOffset.UtcNow||!stillCurrent(leaseId))
                return new(Outcome.NoPermit,0);
            attempted.Add(offer.Id);
            var result=await observe(grant,token);
            if(result is null||!stillCurrent(leaseId)||grant.Expires<=DateTimeOffset.UtcNow)return new(Outcome.Unverified,0);
            // A resumed test cannot send a later pass if an earlier stage
            // failed or was not observed on this actual measurement.
            for(int i=0;i<grant.NextStage-4;i++)
                if(result.Stages[i]!="pass")return new(Outcome.Unverified,0);
            int recorded=0;
            for(int stage=grant.NextStage;stage<=7;stage++)
            {
                token.ThrowIfCancellationRequested();
                if(!stillCurrent(leaseId)||grant.Expires<=DateTimeOffset.UtcNow)return new(Outcome.Unverified,recorded);
                var state=result.Stages[stage-4];
                if(state is not ("pass" or "fail"))return new(Outcome.Unverified,recorded);
                // The original permit covers this short ordered observation,
                // while the controller still enforces the exact next stage.
                var next=grant with {NextStage=stage};
                if(!await report(next,Guid.NewGuid(),stage,state=="pass",token))return new(Outcome.Refused,recorded);
                recorded++;
                if(state=="fail")return new(Outcome.ReportedFailure,recorded);
            }
            return new(Outcome.Reported,recorded);
        }
        finally{serial.Release();}
    }
}
