namespace Ma.Vpn.Desktop;

// Pure acceptance policy for a FUTURE independently verified full-device
// data-path adapter. Neither the existing status/lease ACK nor process
// liveness supplies this evidence. Nothing here opens IPC, starts a probe,
// authorizes a lease, changes network state, or publishes a Connected UI.
// The adapter must independently verify actual kernel-routed probe results,
// guard, strict hybrid transport and binding BEFORE calling this policy.
internal sealed class ManagedFullDeviceTrafficHealth
{
    internal enum State { AwaitingLease, AwaitingEvidence, VerifiedIpv4WithIpv6Denied, VerifiedDualStack, LeaseExpired, ServiceUnavailable, Revoked, Stopped }
    internal enum FamilyPolicy { Unverified, Ipv4OnlyIpv6Denied, DualStack }
    internal enum PathScope { Unverified, SelectedApps, Direct, FullDeviceKernel }
    internal enum EvidenceSource { Unverified, ServiceAcknowledgement, IndependentDataPath }
    internal enum Check { Unverified, Failed, Passed }

    // In-process correlation capability, NOT an authentication mechanism.
    // Allocate once, only from the fixed-service SCM/held process/publisher
    // pin verified by the trusted IPC adapter. Never deserialize from wire.
    // Revalidate the held identity before each use, including ReadState:
    // pass null on loss. Equal values from another session are not authority.
    internal sealed class ServiceBinding
    {
        internal uint ProcessId {get;}
        internal Guid InstanceId {get;}
        internal string ArtifactSha256 {get;}
        private ServiceBinding(uint pid,Guid instanceId,string pin)
        { ProcessId=pid;InstanceId=instanceId;ArtifactSha256=pin; }

        internal static ServiceBinding? FromAuthenticatedService(string serviceName,string pipeName,
            uint pid,Guid instanceId,string publisherVerifiedSha256)
        {
            if(serviceName!=ManagedFullDeviceAuthorization.ServiceName||pipeName!=ManagedFullDeviceAuthorization.PipeName||
               pid<=4||instanceId==Guid.Empty||!FullDeviceServiceIdentityPolicy.ValidSha256(publisherVerifiedSha256))return null;
            return new(pid,instanceId,publisherVerifiedSha256);
        }
        public override string ToString()=>"Private full-device service binding";
    }

    // Generation is the authenticated service's current lease installation
    // generation (advances for every renewal), NOT just assignment version.
    // RemainingAtReceipt must already be reduced by transport/time margins.
    // CurrentFence must come from a fresh authenticated observation of
    // the service's active, unrevoked installation at EACH read/probe,
    // not from replaying the earlier receipt. Pass null when unavailable.
    internal readonly record struct LeaseFence(Guid LeaseId,long Generation,DateTimeOffset ExpiresUtc,FamilyPolicy Families)
    {
        public override string ToString()=>"Private full-device lease fence";
    }
    internal readonly record struct LeaseReceipt(Guid LeaseId,long Generation,DateTimeOffset ExpiresUtc,
        TimeSpan RemainingAtReceipt,FamilyPolicy Families)
    {
        internal LeaseFence Fence=>new(LeaseId,Generation,ExpiresUtc,Families);
        public override string ToString()=>"Private full-device lease receipt";
    }
    internal sealed record ProbeChallenge(Guid Nonce,Guid LeaseId,long Generation,TimeSpan Budget)
    {
        public override string ToString()=>"Private full-device probe challenge";
    }
    // The adapter must correlate an independent verified probe to the
    // locally minted challenge. An ACK or unverified self-report is not a
    // substitute for these measurements, even with matching IDs.
    internal sealed record Evidence(ServiceBinding Binding,Guid Nonce,Guid LeaseId,long Generation,
        EvidenceSource Source,PathScope Path,Check Guard,Check StrictHybrid,FamilyPolicy Families,
        Check Ipv4Dns,Check Ipv4Https,Check Ipv6Dns,Check Ipv6Https,Check Ipv6Denied)
    {
        public override string ToString()=>"Private full-device datapath evidence";
    }

    internal static readonly TimeSpan Freshness=TimeSpan.FromSeconds(20);
    internal static readonly TimeSpan MaxProbeDuration=TimeSpan.FromSeconds(6);
    internal static readonly TimeSpan MaximumLease=TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MinimumProbeBudget=TimeSpan.FromSeconds(2);
    private static readonly TimeSpan ExpiryMargin=TimeSpan.FromMilliseconds(500);

    private readonly ServiceBinding binding;
    private readonly TimeProvider time;
    private readonly object gate=new();
    private sealed record InstalledLease(LeaseReceipt Receipt,long AcceptedAt,TimeSpan Lifetime);
    private sealed record PendingProbe(ProbeChallenge Challenge,long StartedAt);
    private readonly record struct ClockReading(long Stamp,DateTimeOffset Utc);
    private InstalledLease? lease;
    private PendingProbe? pending;
    private long? lastTick,verifiedAt;
    private DateTimeOffset? wallFloor,lastExpiry;
    private long lastGeneration;
    private Guid lastLeaseId;
    private bool expired;
    private State? terminal;

    internal ManagedFullDeviceTrafficHealth(ServiceBinding authenticatedService,TimeProvider? clock=null)
    {
        ArgumentNullException.ThrowIfNull(authenticatedService);
        binding=authenticatedService;
        time=clock??TimeProvider.System;
    }

    // The only positive state exposed is traffic verified, not service
    // authorization, health of other apps, or release of network protection.
    internal State ReadState(ServiceBinding? authenticatedService,LeaseFence? currentFence)
    {
        lock(gate)
        {
            if(!ScopeMatches(authenticatedService)||!TryTime(out var now))return terminal??State.ServiceUnavailable;
            if(!FenceMatches(currentFence))return State.AwaitingLease;
            if(!TryRemaining(now,out _))return terminal??State.LeaseExpired;
            if(pending is {} work&&!Within(work.StartedAt,now.Stamp,work.Challenge.Budget))ClearEvidence();
            if(verifiedAt is long stamp&&Within(stamp,now.Stamp,Freshness)&&lease is {} verified)
                return verified.Receipt.Families==FamilyPolicy.DualStack?State.VerifiedDualStack:State.VerifiedIpv4WithIpv6Denied;
            verifiedAt=null;
            return terminal??State.AwaitingEvidence;
        }
    }

    internal bool AcceptNewLease(ServiceBinding? authenticatedService,LeaseReceipt receipt)
    {
        lock(gate)
        {
            if(!ScopeMatches(authenticatedService)||!TryTime(out var now))return false;
            // A new installation always invalidates the old datapath proof.
            // Malformed, replayed or conflicting updates leave no eligible
            // lease; a duplicate can never extend a deadline or freshness.
            lease=null;expired=false;ClearEvidence();
            if(receipt.LeaseId==Guid.Empty||receipt.LeaseId==lastLeaseId||receipt.Generation<=lastGeneration||
               receipt.ExpiresUtc.Offset!=TimeSpan.Zero||receipt.ExpiresUtc<=now.Utc||
               (lastExpiry is {} earlier&&receipt.ExpiresUtc<=earlier)||
               receipt.Families is not (FamilyPolicy.Ipv4OnlyIpv6Denied or FamilyPolicy.DualStack)||
               receipt.RemainingAtReceipt<=TimeSpan.Zero||receipt.RemainingAtReceipt>MaximumLease)return false;
            var wallRemaining=receipt.ExpiresUtc-now.Utc;
            if(wallRemaining>MaximumLease)return false;
            var lifetime=Min(wallRemaining,receipt.RemainingAtReceipt);
            lease=new(receipt,now.Stamp,lifetime);
            lastGeneration=receipt.Generation;lastLeaseId=receipt.LeaseId;lastExpiry=receipt.ExpiresUtc;
            return true;
        }
    }

    internal ProbeChallenge? BeginProbe(ServiceBinding? authenticatedService,LeaseFence? currentFence)
    {
        lock(gate)
        {
            if(!ScopeMatches(authenticatedService)||!TryTime(out var now)||!FenceMatches(currentFence)||
               !TryRemaining(now,out var remaining))return null;
            if(pending is {} old)
            {
                if(Within(old.StartedAt,now.Stamp,old.Challenge.Budget))return null;
                ClearEvidence();
            }
            // Leave time before both lease deadlines. Only one local
            // challenge may be outstanding; the verified result must
            // arrive within this exact budget, not a remote timestamp.
            var budget=Min(MaxProbeDuration,remaining-ExpiryMargin);
            if(terminal is not null||budget<MinimumProbeBudget||lease is not {} current)return null;
            var challenge=new ProbeChallenge(Guid.NewGuid(),current.Receipt.LeaseId,current.Receipt.Generation,budget);
            pending=new(challenge,now.Stamp);
            return challenge;
        }
    }

    internal bool CompleteProbe(ServiceBinding? authenticatedService,LeaseFence? currentFence,Evidence? observation)
    {
        lock(gate)
        {
            if(!ScopeMatches(authenticatedService)||!TryTime(out var now)||!FenceMatches(currentFence)||
               !TryRemaining(now,out _)||pending is not {} requested)
                return false;
            // Consume each challenge once, even on failure. A stale,
            // partial, misrouted or contradictory reply clears health;
            // no subsequent delayed reply can complete this challenge.
            ClearEvidence();
            var expected=requested.Challenge;
            if(observation is not {Source:EvidenceSource.IndependentDataPath,Path:PathScope.FullDeviceKernel,
                    Guard:Check.Passed,StrictHybrid:Check.Passed,Ipv4Dns:Check.Passed,Ipv4Https:Check.Passed}||
               lease is not {} current||!FamiliesMatch(current.Receipt.Families,observation)||
               !ReferenceEquals(observation.Binding,binding)||observation.Nonce!=expected.Nonce||
               observation.LeaseId!=expected.LeaseId||observation.Generation!=expected.Generation||
               !Within(requested.StartedAt,now.Stamp,expected.Budget))return false;
            // Measure freshness from request, not completion. Slow or
            // replayed evidence cannot restart the freshness window.
            verifiedAt=requested.StartedAt;
            return true;
        }
    }

    internal void Stop(){lock(gate)Terminate(State.Stopped);}
    internal void Revoke(ServiceBinding? authenticatedService)
    {lock(gate){if(ScopeMatches(authenticatedService))Terminate(State.Revoked);}}
    internal void LoseService(){lock(gate)Terminate(State.ServiceUnavailable);}

    // A denied IPv6 path is a distinct, narrower verified scope, not
    // dual-stack connectivity. Both families' expected behaviors must be
    // independently measured, and the authenticated lease/install policy
    // must agree. A failed IPv6 probe alone is not proof of kernel denial.
    private static bool FamiliesMatch(FamilyPolicy expected,Evidence evidence) => expected==evidence.Families &&
        (expected switch
        {
            FamilyPolicy.Ipv4OnlyIpv6Denied=>evidence.Ipv6Dns==Check.Unverified&&
                evidence.Ipv6Https==Check.Unverified&&evidence.Ipv6Denied==Check.Passed,
            FamilyPolicy.DualStack=>evidence.Ipv6Dns==Check.Passed&&
                evidence.Ipv6Https==Check.Passed&&evidence.Ipv6Denied==Check.Unverified,
            _=>false
        });

    private bool FenceMatches(LeaseFence? currentFence)
    {
        if(lease is not {} current)return false;
        if(currentFence==current.Receipt.Fence)return true;
        // A missing, changed or unexpected active lease cannot keep a
        // previously verified datapath eligible. Retire the local copy
        // but preserve generation/expiry high-water marks against replay.
        lease=null;expired=false;ClearEvidence();return false;
    }

    private bool ScopeMatches(ServiceBinding? authenticatedService)
    {
        if(terminal is not null)return false;
        if(ReferenceEquals(authenticatedService,binding))return true;
        Terminate(State.ServiceUnavailable);return false;
    }

    private bool TryTime(out ClockReading now)
    {
        now=default;
        try
        {
            var stamp=time.GetTimestamp();
            var utc=time.GetUtcNow();
            if(time.TimestampFrequency<=0||(lastTick is long last&&stamp<last))
            {Terminate(State.ServiceUnavailable);return false;}
            lastTick=stamp;
            // A wall-clock rollback cannot restore an expired lease or
            // increase its original monotonic budget.
            if(wallFloor is not {} floor||utc>floor)wallFloor=utc;
            now=new(stamp,wallFloor.Value);
            return true;
        }
        catch(Exception){Terminate(State.ServiceUnavailable);return false;}
    }

    private bool TryRemaining(ClockReading now,out TimeSpan remaining)
    {
        remaining=TimeSpan.Zero;
        if(terminal is not null||lease is not {} current||expired)return false;
        if(!TryElapsed(current.AcceptedAt,now.Stamp,out var elapsed))return false;
        remaining=Min(current.Lifetime-elapsed,current.Receipt.ExpiresUtc-now.Utc);
        if(remaining>TimeSpan.Zero)return true;
        expired=true;ClearEvidence();return false;
    }

    private bool Within(long start,long now,TimeSpan budget) =>
        TryElapsed(start,now,out var elapsed)&&elapsed<budget;

    private bool TryElapsed(long start,long now,out TimeSpan elapsed)
    {
        elapsed=default;
        try
        {
            elapsed=time.GetElapsedTime(start,now);
            if(now>=start&&elapsed>=TimeSpan.Zero)return true;
        }
        catch(Exception){}
        Terminate(State.ServiceUnavailable);return false;
    }

    private void ClearEvidence(){pending=null;verifiedAt=null;}
    private void Terminate(State reason)
    {terminal??=reason;lease=null;ClearEvidence();}
    private static TimeSpan Min(TimeSpan a,TimeSpan b)=>a<b?a:b;
}
