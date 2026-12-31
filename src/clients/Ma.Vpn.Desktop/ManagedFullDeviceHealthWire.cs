using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Health=Ma.Vpn.Desktop.ManagedFullDeviceTrafficHealth;

namespace Ma.Vpn.Desktop;

// Candidate only. Counter, current lease and service ticket must arrive from
// the authenticated fixed-service adapter; the proof signer is independent.
// No provider, IPC integration, health display, service or network action.
internal static class ManagedFullDeviceHealthWire
{
    internal const int MaximumEvidenceBytes=2048, Ed25519PublicKeyBytes=32, Ed25519SignatureBytes=64;
    internal const long MinimumBudgetNanos=2_000_000_000,MaximumBudgetNanos=6_000_000_000,ExpiryMarginNanos=500_000_000;
    private static readonly byte[] Domain=Encoding.ASCII.GetBytes("Ma.VPN.PrivateFullDevice.KernelHealth.v1\0");

    internal delegate bool VerifyEd25519(ReadOnlySpan<byte> publicKey,ReadOnlySpan<byte> message,ReadOnlySpan<byte> signature);

    internal sealed record ScopeFields(string ServiceName,string PipeName,uint ProcessId,string InstanceId,
        string ArtifactSha256,string BrokerScopeSha256,string DeviceId)
    {
        public override string ToString()=>"Private full-device wire scope";
    }

    // Only the future trusted adapter creates this from its already held
    // service binding and freshly authenticated console/device. Equal wire
    // values or a reconstructed object are not authentication.
    internal sealed class AuthenticatedScope
    {
        internal Health.ServiceBinding Binding {get;}
        internal ScopeFields Fields {get;}
        private AuthenticatedScope(Health.ServiceBinding binding,ScopeFields fields)
        {Binding=binding;Fields=fields;}

        internal static AuthenticatedScope? FromAuthenticatedBinding(Health.ServiceBinding? binding,string brokerScopeSha256,Guid deviceId)
        {
            if(binding is null||deviceId==Guid.Empty||!FullDeviceServiceIdentityPolicy.ValidSha256(brokerScopeSha256))return null;
            var fields=new ScopeFields(ManagedFullDeviceAuthorization.ServiceName,ManagedFullDeviceAuthorization.PipeName,
                binding.ProcessId,binding.InstanceId.ToString("D"),binding.ArtifactSha256,brokerScopeSha256,deviceId.ToString("D"));
            return ValidScope(fields)?new(binding,fields):null;
        }
        public override string ToString()=>"Private authenticated full-device scope";
    }

    // Exactly the Go TrafficProbeTicket fields, in their canonical order.
    // These are values from an authenticated service response, not values
    // inferred from an untrusted independent observation.
    internal sealed record Ticket(ScopeFields Scope,string Nonce,long BrokerCounter,string LeaseId,long Generation,
        long LeaseExpiresUnixNanos,long DeadlineUnixNanos,long BudgetNanos,Health.FamilyPolicy Families)
    {
        public override string ToString()=>"Private full-device wire ticket";
    }

    internal sealed class SignatureTrust
    {
        private readonly byte[] verifierPin;
        private readonly VerifyEd25519 verifier;
        private SignatureTrust(byte[] immutablePin,VerifyEd25519 provider)
        {verifierPin=immutablePin;verifier=provider;}

        // Release and verifier trust pins must come from separate reviewed
        // trust input. A delegate is necessary until a reviewed native
        // Ed25519 provider is available. Null is a closed gate.
        internal static SignatureTrust? Create(ReadOnlySpan<byte> verifierKey,ReadOnlySpan<byte> releasePublisherKey,VerifyEd25519? provider)
        {
            if(provider is null||!ValidKey(verifierKey)||!ValidKey(releasePublisherKey)||
                CryptographicOperations.FixedTimeEquals(verifierKey,releasePublisherKey))return null;
            return new(verifierKey.ToArray(),provider);
        }

        // All admissible successful observations have one canonical byte
        // representation because every field (including all passed stages)
        // is fixed by the locally bound ticket and required family policy.
        // Parse bounded copied UTF8 and compare that exact representation;
        // even correctly signed duplicate, unknown, reordered, escaped,
        // floating point or otherwise noncanonical fields are refused.
        internal bool VerifyCanonical(Ticket expected,ReadOnlySpan<byte> raw,ReadOnlySpan<byte> signature)
        {
            if(raw.Length is 0 or >MaximumEvidenceBytes||signature.Length!=Ed25519SignatureBytes||!ValidTicket(expected))return false;
            var copy=raw.ToArray();
            var sig=signature.ToArray();
            byte[]? message=null;
            try
            {
                using var parsed=JsonDocument.Parse(copy,new JsonDocumentOptions{MaxDepth=4});
                if(parsed.RootElement.ValueKind!=JsonValueKind.Object||
                   !CryptographicOperations.FixedTimeEquals(copy,CanonicalEvidence(expected)))return false;
                message=new byte[Domain.Length+copy.Length];
                Domain.CopyTo(message,0);copy.CopyTo(message,Domain.Length);
                return verifier(verifierPin,message,sig);
            }
            catch(Exception){return false;}
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
                CryptographicOperations.ZeroMemory(sig);
                if(message is not null)CryptographicOperations.ZeroMemory(message);
            }
        }
    }

    private static bool ValidKey(ReadOnlySpan<byte> pin)
    {
        if(pin.Length!=Ed25519PublicKeyBytes)return false;
        byte nonzero=0;
        foreach(byte b in pin)nonzero|=b;
        return nonzero!=0;
    }
    private static bool ValidId(string? value)=>value is {Length:36}&&
        Guid.TryParseExact(value,"D",out var id)&&id!=Guid.Empty&&id.ToString("D")==value;
    private static bool ValidScope(ScopeFields? s)=>s is not null&&
        s.ServiceName==ManagedFullDeviceAuthorization.ServiceName&&s.PipeName==ManagedFullDeviceAuthorization.PipeName&&
        s.ProcessId>4&&ValidId(s.InstanceId)&&ValidId(s.DeviceId)&&
        FullDeviceServiceIdentityPolicy.ValidSha256(s.ArtifactSha256)&&FullDeviceServiceIdentityPolicy.ValidSha256(s.BrokerScopeSha256);
    internal static bool ValidTicket(Ticket? t)=>t is not null&&ValidScope(t.Scope)&&ValidId(t.Nonce)&&ValidId(t.LeaseId)&&
        t.BrokerCounter>0&&t.Generation>0&&t.BudgetNanos is >=MinimumBudgetNanos and <=MaximumBudgetNanos&&
        t.DeadlineUnixNanos>t.BudgetNanos&&t.LeaseExpiresUnixNanos>ExpiryMarginNanos&&
        t.DeadlineUnixNanos<=t.LeaseExpiresUnixNanos-ExpiryMarginNanos&&
        t.Families is Health.FamilyPolicy.Ipv4OnlyIpv6Denied or Health.FamilyPolicy.DualStack;

    // Canonical positive Go evidence, no optional fields or stage claims.
    internal static byte[] CanonicalEvidence(Ticket t)
    {
        if(!ValidTicket(t))throw new ArgumentException("Invalid private wire ticket.");
        using var buffer=new MemoryStream();
        using(var json=new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();json.WriteNumber("version",1);
            WriteTicket(json,t);
            json.WriteNumber("source",(int)Health.EvidenceSource.IndependentDataPath);
            json.WriteNumber("path",(int)Health.PathScope.FullDeviceKernel);
            json.WriteNumber("guard",(int)Health.Check.Passed);json.WriteNumber("strictHybrid",(int)Health.Check.Passed);
            json.WriteNumber("ipv4Dns",(int)Health.Check.Passed);json.WriteNumber("ipv4Https",(int)Health.Check.Passed);
            int ipv6=t.Families==Health.FamilyPolicy.DualStack?(int)Health.Check.Passed:(int)Health.Check.Unverified;
            json.WriteNumber("ipv6Dns",ipv6);json.WriteNumber("ipv6Https",ipv6);
            json.WriteNumber("ipv6Denied",ipv6==(int)Health.Check.Passed?(int)Health.Check.Unverified:(int)Health.Check.Passed);
            json.WriteEndObject();
        }
        return buffer.ToArray();
    }

    // One exact Go field order shared by the independent evidence and
    // dormant authenticated health request/response codecs.
    internal static void WriteScope(Utf8JsonWriter json,ScopeFields scope)
    {
        json.WriteStartObject("scope");
        json.WriteString("serviceName",scope.ServiceName);json.WriteString("pipeName",scope.PipeName);
        json.WriteNumber("processId",scope.ProcessId);json.WriteString("instanceId",scope.InstanceId);
        json.WriteString("artifactSha256",scope.ArtifactSha256);json.WriteString("brokerScopeSha256",scope.BrokerScopeSha256);
        json.WriteString("deviceId",scope.DeviceId);json.WriteEndObject();
    }

    internal static void WriteTicket(Utf8JsonWriter json,Ticket t)
    {
        json.WriteStartObject("ticket");WriteScope(json,t.Scope);
        json.WriteString("nonce",t.Nonce);json.WriteNumber("brokerCounter",t.BrokerCounter);
        json.WriteString("leaseId",t.LeaseId);json.WriteNumber("generation",t.Generation);
        json.WriteNumber("leaseExpiresUnixNanos",t.LeaseExpiresUnixNanos);json.WriteNumber("deadlineUnixNanos",t.DeadlineUnixNanos);
        json.WriteNumber("budgetNanos",t.BudgetNanos);json.WriteNumber("families",(int)t.Families);json.WriteEndObject();
    }

    // Share an observed UTC high-water mark with the existing health
    // policy. A forward jump seen during ticket-only processing must not
    // be forgotten by the policy after a later wall-clock rollback.
    private sealed class SharedClock(TimeProvider source) : TimeProvider
    {
        private readonly object gate=new();
        private DateTimeOffset floor;
        public override long TimestampFrequency=>source.TimestampFrequency;
        public override long GetTimestamp()=>source.GetTimestamp();
        public override DateTimeOffset GetUtcNow()
        {
            lock(gate)
            {
                var current=source.GetUtcNow();
                if(!TryUnixNanos(current,out _))throw new InvalidOperationException("Private UTC clock unavailable.");
                if(current>floor)floor=current;
                return floor;
            }
        }
    }

    private static Health.LeaseFence? CanonicalFence(Health.LeaseFence? fence) =>
        fence is {} f&&f.LeaseId!=Guid.Empty&&f.Generation>0&&TryUnixNanos(f.ExpiresUtc,out _)&&
        f.Families is Health.FamilyPolicy.Ipv4OnlyIpv6Denied or Health.FamilyPolicy.DualStack?f:null;

    // The local challenge and exact lease receipt remain enforced by the
    // existing pure health model. This additional session binds the signed
    // Go ticket, trusted broker counter and wall deadlines to that challenge.
    internal sealed class Session
    {
        private readonly object gate=new();
        private readonly AuthenticatedScope scope;
        private readonly SignatureTrust trust;
        private readonly TimeProvider time;
        private readonly Health model;
        private sealed record Pending(Health.ProbeChallenge Challenge,Health.LeaseFence Fence,long Counter,
            long StartedAt,long LocalDeadlineNanos,Ticket? BoundTicket=null,ManagedFullDeviceHealthBroker.Claim? BrokerClaim=null);
        private Pending? pending;
        private long lastCounter,lastStamp,wallFloor;
        private bool haveClock,terminal;
        private int challenges;
        private const int MaximumChallengesPerLease=32;

        internal Session(AuthenticatedScope authenticated,SignatureTrust signatureTrust,TimeProvider? clock=null)
        {
            ArgumentNullException.ThrowIfNull(authenticated);
            ArgumentNullException.ThrowIfNull(signatureTrust);
            scope=authenticated;trust=signatureTrust;time=new SharedClock(clock??TimeProvider.System);
            model=new(authenticated.Binding,time);
        }

        internal bool AcceptNewLease(AuthenticatedScope? current,Health.LeaseReceipt receipt)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out _,out _))return false;
                pending=null;challenges=0;
                // Go ticket UTC values must be representable signed nanos.
                if(!TryUnixNanos(receipt.ExpiresUtc,out _))
                    return model.AcceptNewLease(scope.Binding,default);
                return model.AcceptNewLease(scope.Binding,receipt);
            }
        }

        internal Health.ProbeChallenge? BeginProbe(AuthenticatedScope? current,Health.LeaseFence? fence,long signedBrokerCounter)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out var stamp,out var wall))return null;
                fence=CanonicalFence(fence);
                if(fence is null){RejectPending(null);_ = model.ReadState(scope.Binding,null);return null;}
                if(signedBrokerCounter<=lastCounter)return null;
                lastCounter=signedBrokerCounter; // monotonic, never reset on renewal
                if(pending is {} earlier)
                {
                    if(fence==earlier.Fence&&Within(earlier,stamp,wall))return null;
                    RejectPending(fence);
                }
                if(challenges>=MaximumChallengesPerLease||fence is not {} actual)return null;
                var challenge=model.BeginProbe(scope.Binding,fence);
                if(challenge is null)return null;
                try
                {
                    long budget=checked(challenge.Budget.Ticks*100);
                    if(!TryUnixNanos(actual.ExpiresUtc,out var expiry))throw new InvalidOperationException();
                    long deadline=Math.Min(checked(wall+budget),checked(expiry-ExpiryMarginNanos));
                    pending=new(challenge,actual,signedBrokerCounter,stamp,deadline);
                    challenges++;
                    return challenge;
                }
                catch(Exception){model.CompleteProbe(scope.Binding,fence,null);return null;}
            }
        }

        // A dormant broker claim can be minted only for the actual reserved
        // counter of the same enrolled device. This object identity stays
        // associated with one local pending challenge until reply/refusal.
        internal ManagedFullDeviceHealthBroker.Claim? BeginBrokerClaim(AuthenticatedScope? current,Health.LeaseFence? fence,
            Guid enrolledDevice,long reservedCounter)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||scope.Fields.DeviceId!=enrolledDevice.ToString("D")||
                   reservedCounter<=lastCounter)return null;
                if(pending is {BrokerClaim:not null})
                {
                    // The newly persisted counter supersedes the older
                    // pending broker request even if this attempted refresh
                    // is refused. No old claim can still be dispatched.
                    lastCounter=reservedCounter;
                    RejectPending(CanonicalFence(fence));
                    return null;
                }
                if(BeginProbe(current,fence,reservedCounter) is not {} challenge||pending is not {} p||
                   !TryUnixNanos(p.Fence.ExpiresUtc,out var expiry))return null;
                var ticket=new Ticket(scope.Fields,challenge.Nonce.ToString("D"),reservedCounter,challenge.LeaseId.ToString("D"),
                    challenge.Generation,expiry,p.LocalDeadlineNanos,challenge.Budget.Ticks*100,p.Fence.Families);
                if(!ValidTicket(ticket)){RejectPending(fence);return null;}
                var claim=new ManagedFullDeviceHealthBroker.Claim(ticket);
                pending=p with {BrokerClaim=claim};
                return claim;
            }
        }

        // Recheck local deadline and exact current lease after signing,
        // before any future authenticated transport sends the request.
        internal bool IsCurrentBrokerClaim(AuthenticatedScope? current,Health.LeaseFence? fence,ManagedFullDeviceHealthBroker.Claim claim)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out var stamp,out var wall))return false;
                fence=CanonicalFence(fence);
                if(pending is not {BrokerClaim:{} owned} p||!ReferenceEquals(owned,claim))return false;
                if(p.Counter!=lastCounter||fence!=p.Fence||!Within(p,stamp,wall)){RejectPending(fence);return false;}
                return true;
            }
        }

        internal void RejectBrokerClaim(AuthenticatedScope? current,Health.LeaseFence? fence,ManagedFullDeviceHealthBroker.Claim? claim)
        {
            lock(gate)
            {
                if(!ScopeMatches(current))return;
                if(pending is {BrokerClaim:{} owned}&&ReferenceEquals(owned,claim))
                    RejectPending(CanonicalFence(fence));
            }
        }

        // Broker replies are one canonical envelope from the still held,
        // authenticated service. Never accept independent proof alone for
        // a broker claim or authorize a later/earlier unrelated request.
        internal bool CompleteBrokerResponse(AuthenticatedScope? current,Health.LeaseFence? fence,
            ManagedFullDeviceHealthBroker.Claim claim,long currentPersistedCounter,ReadOnlySpan<byte> raw)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out var stamp,out var wall))return false;
                fence=CanonicalFence(fence);
                if(pending is not {BrokerClaim:{} owned} p||!ReferenceEquals(owned,claim))return false;
                pending=null;
                if(currentPersistedCounter!=p.Counter||p.Counter!=lastCounter||fence!=p.Fence||!Within(p,stamp,wall))
                {model.CompleteProbe(scope.Binding,fence,null);return false;}
                using var proof=ManagedFullDeviceHealthBroker.DecodeProofResponse(owned,raw,trust);
                if(proof is null||!TicketMatches(proof.Ticket,p,wall)||
                    proof.Ticket.DeadlineUnixNanos>owned.Requested.DeadlineUnixNanos)
                {model.CompleteProbe(scope.Binding,fence,null);return false;}
                // Decoder already verified exact Ed25519 bytes under the
                // independent pin; don't launch a second verifier. Recheck
                // the current local monotonic/wall deadline AFTER verification.
                return CompleteVerifiedProof(p with {BoundTicket=proof.Ticket},fence);
            }
        }

        // Bind a distinct ticket obtained from a verified fixed-service IPC
        // response BEFORE accepting any verifier proof. The service may
        // choose a slightly later deadline because of transit; the desktop
        // still enforces the earlier local start + monotonic/wall budget.
        internal bool BindServiceTicket(AuthenticatedScope? current,Health.LeaseFence? fence,Ticket ticket)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out var stamp,out var wall))return false;
                fence=CanonicalFence(fence);
                if(fence is null){RejectPending(null);_ = model.ReadState(scope.Binding,null);return false;}
                if(pending is not {BoundTicket:null,BrokerClaim:null} p||fence!=p.Fence||!Within(p,stamp,wall)||
                    !TicketMatches(ticket,p,wall))
                {RejectPending(fence);return false;}
                pending=p with {BoundTicket=ticket};
                return true;
            }
        }

        // Consume once regardless of result. The only positive pathway
        // constructs typed independent evidence after exact wire signature
        // validation, then rechecks local deadlines in the existing model.
        internal bool CompleteProbe(AuthenticatedScope? current,Health.LeaseFence? fence,
            ReadOnlySpan<byte> raw,ReadOnlySpan<byte> signature)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out var stamp,out var wall))return false;
                fence=CanonicalFence(fence);
                if(fence is null){RejectPending(null);_ = model.ReadState(scope.Binding,null);return false;}
                if(pending is not {} p)return false;
                pending=null;
                if(p.BrokerClaim is not null)
                {model.CompleteProbe(scope.Binding,fence,null);return false;}
                return CompleteProof(p,fence,raw,signature,stamp,wall);
            }
        }

        private bool CompleteProof(Pending p,Health.LeaseFence? fence,ReadOnlySpan<byte> raw,ReadOnlySpan<byte> signature,long stamp,long wall)
        {
            if(p.BoundTicket is not {} ticket||fence!=p.Fence||!Within(p,stamp,wall)||
                !trust.VerifyCanonical(ticket,raw,signature))
            {model.CompleteProbe(scope.Binding,fence,null);return false;}
            return CompleteVerifiedProof(p,fence);
        }

        // Called only after independently verified proof acceptance,
        // never from raw claim/ACK. Check deadline again after the verifier.
        private bool CompleteVerifiedProof(Pending p,Health.LeaseFence? fence)
        {
            if(terminal||fence!=p.Fence||!TryTime(out var stamp,out var wall)||!Within(p,stamp,wall))
            {model.CompleteProbe(scope.Binding,fence,null);return false;}
            bool dual=p.Fence.Families==Health.FamilyPolicy.DualStack;
            var observation=new Health.Evidence(scope.Binding,p.Challenge.Nonce,p.Challenge.LeaseId,p.Challenge.Generation,
                Health.EvidenceSource.IndependentDataPath,Health.PathScope.FullDeviceKernel,Health.Check.Passed,Health.Check.Passed,
                p.Fence.Families,Health.Check.Passed,Health.Check.Passed,
                dual?Health.Check.Passed:Health.Check.Unverified,dual?Health.Check.Passed:Health.Check.Unverified,
                dual?Health.Check.Unverified:Health.Check.Passed);
            return model.CompleteProbe(scope.Binding,fence,observation);
        }

        internal Health.State ReadState(AuthenticatedScope? current,Health.LeaseFence? fence)
        {
            lock(gate)
            {
                fence=CanonicalFence(fence);
                if(ScopeMatches(current)&&TryTime(out var stamp,out var wall)&&pending is {} p&&
                   (fence!=p.Fence||!Within(p,stamp,wall)))RejectPending(fence);
                return model.ReadState(scope.Binding,fence);
            }
        }
        internal void Stop(){lock(gate){terminal=true;pending=null;model.Stop();}}
        internal void Revoke(AuthenticatedScope? current)
        {lock(gate){if(ScopeMatches(current)){terminal=true;pending=null;model.Revoke(scope.Binding);}}}
        internal void LoseService(){lock(gate){terminal=true;pending=null;model.LoseService();}}

        private bool ScopeMatches(AuthenticatedScope? current)
        {
            if(terminal)return false;
            if(ReferenceEquals(scope,current))return true;
            terminal=true;pending=null;model.LoseService();return false;
        }
        private void RejectPending(Health.LeaseFence? fence)
        {
            if(pending is not null){pending=null;model.CompleteProbe(scope.Binding,fence,null);}
        }
        private bool TryTime(out long stamp,out long wall)
        {
            stamp=wall=0;
            try
            {
                stamp=time.GetTimestamp();
                if(time.TimestampFrequency<=0||stamp<0||(haveClock&&stamp<lastStamp)||
                   !TryUnixNanos(time.GetUtcNow(),out wall))throw new InvalidOperationException();
                haveClock=true;lastStamp=stamp;wallFloor=Math.Max(wallFloor,wall);wall=wallFloor;
                return true;
            }
            catch(Exception){terminal=true;pending=null;model.LoseService();return false;}
        }
        private bool Within(Pending p,long stamp,long wall)
        {
            try
            {
                var elapsed=time.GetElapsedTime(p.StartedAt,stamp);
                return stamp>=p.StartedAt&&elapsed>=TimeSpan.Zero&&elapsed<p.Challenge.Budget&&
                    wall<p.LocalDeadlineNanos&&(p.BoundTicket is null||BeforeGoDeadline(wall,p.BoundTicket.DeadlineUnixNanos));
            }
            catch(Exception){return false;}
        }
        private bool TicketMatches(Ticket t,Pending p,long wall)
        {
            if(!ValidTicket(t)||t.Scope!=scope.Fields||t.Nonce!=p.Challenge.Nonce.ToString("D")||
                t.BrokerCounter!=p.Counter||t.LeaseId!=p.Fence.LeaseId.ToString("D")||t.Generation!=p.Fence.Generation||
                !TryUnixNanos(p.Fence.ExpiresUtc,out var expiry)||t.LeaseExpiresUnixNanos!=expiry||
                t.Families!=p.Fence.Families||t.BudgetNanos!=p.Challenge.Budget.Ticks*100||
                !BeforeGoDeadline(wall,t.DeadlineUnixNanos))return false;
            // Do not accept a deadline farther in the future than the
            // authenticated service's exact requested budget.
            return t.DeadlineUnixNanos-wall<=t.BudgetNanos;
        }
    }

    // .NET UTC ticks resolve 100ns; Go can issue an arbitrary integer
    // nanosecond deadline. Round the latter DOWN so an ambiguous final
    // .NET tick can never extend a Go wall deadline.
    private static bool BeforeGoDeadline(long wall,long deadline)=>wall<deadline-deadline%100;

    internal static bool TryUnixNanos(DateTimeOffset utc,out long nanos)
    {
        nanos=0;
        if(utc.Offset!=TimeSpan.Zero)return false;
        try{nanos=checked((utc.UtcTicks-DateTimeOffset.UnixEpoch.UtcTicks)*100);return nanos>0;}
        catch(OverflowException){return false;}
    }
}
