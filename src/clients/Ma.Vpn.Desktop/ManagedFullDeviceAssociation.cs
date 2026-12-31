using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Wire=Ma.Vpn.Desktop.ManagedFullDeviceHealthWire;
using Health=Ma.Vpn.Desktop.ManagedFullDeviceTrafficHealth;

namespace Ma.Vpn.Desktop;

// Dormant client of the opt-in device API. The only possible output is an
// independently verified, exact enrolled-key association for the pending
// held-service challenge. It is not a lease, permission to route, or health.
internal static class ManagedFullDeviceAssociation
{
    internal const int MaximumChallengeBytes=2048,MaximumPayloadBytes=2048,MaximumResponseBytes=4096,MaximumRequestBytes=2048;
    private const long MaximumLeaseNanos=60_000_000_000,MaximumWindowNanos=10_000_000_000,MarginNanos=500_000_000,
        IssuanceToleranceNanos=5_000_000_000;
    private static readonly byte[] RequestDomain=Encoding.ASCII.GetBytes("Ma.VPN.Device.FullDeviceAssociation.v1\0"),
        ResponseDomain=Encoding.ASCII.GetBytes("Ma.VPN.PrivateFullDevice.EnrolledDeviceAssociation.v1\0");
    private static readonly JsonSerializerOptions Options=new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive=false,AllowDuplicateProperties=false,RespectRequiredConstructorParameters=true,
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,NumberHandling=JsonNumberHandling.Strict,MaxDepth=5
    };
    internal sealed record Challenge(Wire.ScopeFields Scope,string ControlOrigin,string Nonce,string LeaseId,long Generation,
        long LeaseExpiresUnixNanos,int Families,long DeadlineUnixNanos)
    {public override string ToString()=>"Private device association challenge";}
    private sealed record Claim(string DeviceId,long Counter,Challenge Challenge);
    private sealed record RequestFrame(string DeviceId,long Counter,Challenge Challenge,string Proof);
    private sealed record Envelope(string Payload,string Signature);
    private sealed record Statement(int Version,string AuthoritySha256,Challenge Challenge,string DeviceSpki,string DeviceKeySha256,
        long IssuedUnixNanos,long ExpiresUnixNanos);

    // Independent deployment trust only, never created from service or API
    // response fields. No production trust bundle is wired to this code.
    internal sealed record RolePins(string Controller,string Staging,string NodeLease,string NodeVerifier,string NodeBootstrap)
    {public override string ToString()=>"Private device association role pins";}
    internal sealed class Trust
    {
        private readonly byte[] controllerSpki;
        internal string Origin {get;}
        internal string ArtifactSha256 {get;}
        internal string ControllerPin {get;}
        private Trust(byte[] spki,string origin,string artifact,string pin)
        {controllerSpki=spki;Origin=origin;ArtifactSha256=artifact;ControllerPin=pin;}

        internal static Trust? Create(ReadOnlySpan<byte> controllerSpki,RolePins? pins,string approvedOrigin,string approvedArtifact)
        {
            if(pins is null||!ValidOrigin(approvedOrigin)||!ValidDigest(approvedArtifact)||controllerSpki.Length is 0 or >1024)return null;
            var roles=new[]{pins.Controller,pins.Staging,pins.NodeLease,pins.NodeVerifier,pins.NodeBootstrap};
            if(roles.Any(p=>!ValidDigest(p))||roles.Distinct(StringComparer.Ordinal).Count()!=roles.Length)return null;
            var original=controllerSpki.ToArray();
            try
            {
                if(Hash(original)!=pins.Controller)return null;
                using RSA key=RSA.Create();
                key.ImportSubjectPublicKeyInfo(original,out int read);
                return read==original.Length&&key.KeySize is 3072 or 4096&&
                    key.ExportParameters(false).Exponent!.AsSpan().SequenceEqual(new byte[]{1,0,1})&&
                    key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(original)?
                    new(original,approvedOrigin,approvedArtifact,pins.Controller):null;
            }
            catch(Exception){return null;}
        }

        internal int SignatureBytes
        {
            get
            {
                using RSA key=RSA.Create();
                key.ImportSubjectPublicKeyInfo(controllerSpki,out _);
                return key.KeySize/8;
            }
        }

        internal bool Verify(ReadOnlySpan<byte> payload,ReadOnlySpan<byte> signature)
        {
            if(payload.Length is 0 or >MaximumPayloadBytes||signature.Length!=SignatureBytes)return false;
            using RSA key=RSA.Create();
            key.ImportSubjectPublicKeyInfo(controllerSpki,out _);
            byte[] message=new byte[ResponseDomain.Length+payload.Length];
            try
            {
                ResponseDomain.CopyTo(message,0);payload.CopyTo(message.AsSpan(ResponseDomain.Length));
                return key.VerifyData(message,signature,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            }
            finally{CryptographicOperations.ZeroMemory(message);}
        }
    }

    // Only the future held-service adapter supplies this from a fresh,
    // authenticated service observation, not from parsed response fields.
    internal sealed record CurrentInstallation(Wire.AuthenticatedScope? Scope,Health.LeaseFence? Fence)
    {public override string ToString()=>"Private current installed service";}
    internal sealed class Pending(Challenge challenge,Health.LeaseFence fence,long startedAt,long startedWall,long budget)
    {
        internal Challenge Challenge {get;}=challenge;
        internal Health.LeaseFence Fence {get;}=fence;
        internal long StartedAt {get;}=startedAt;
        internal long StartedWall {get;}=startedWall;
        internal long Budget {get;}=budget;
        public override string ToString()=>"Private pending device association";
    }

    // One session per held authenticated service scope. One request for a
    // strictly advancing lease; any refused/lost valid challenge is spent.
    // All post-request acceptance uses the same opaque scope object and a
    // freshly verified exact active lease fence (never profile/lease ACK).
    internal sealed class Session
    {
        private readonly object gate=new(),handoffKey=new();
        private readonly Wire.AuthenticatedScope scope;
        private readonly Trust trust;
        private readonly TimeProvider time;
        private Pending? pending;
        private ValidatedAssociation? active;
        private bool terminal,haveClock;
        private long lastStamp,wallFloor,lastGeneration,lastExpiry;
        private string? lastLease;
        internal string Origin=>trust.Origin;
        internal Session(Wire.AuthenticatedScope scope,Trust trust,TimeProvider? clock=null)
        {
            ArgumentNullException.ThrowIfNull(scope);ArgumentNullException.ThrowIfNull(trust);
            if(!ValidScope(scope.Fields)||scope.Fields.ArtifactSha256!=trust.ArtifactSha256)
                throw new ArgumentException("Private service scope unavailable.");
            this.scope=scope;this.trust=trust;time=clock??TimeProvider.System;
        }

        internal Pending? Begin(CurrentInstallation? current,ReadOnlySpan<byte> raw)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!TryTime(out long stamp,out long wall))return null;
                var challenge=DecodeChallenge(raw);
                if(challenge is null||challenge.Scope!=scope.Fields||challenge.ControlOrigin!=trust.Origin||
                   current?.Fence is not {} fence||!FenceMatches(challenge,fence)||
                   challenge.Generation<=lastGeneration||challenge.LeaseId==lastLease||
                   challenge.LeaseExpiresUnixNanos<=lastExpiry||
                   challenge.LeaseExpiresUnixNanos-wall>MaximumLeaseNanos||
                   !Before(wall,challenge.DeadlineUnixNanos)||challenge.DeadlineUnixNanos-wall>MaximumWindowNanos)return null;
                Invalidate();
                long budget=challenge.DeadlineUnixNanos-wall;
                // The service's original wall deadline may be a fractional
                // .NET tick; round down for every local elapsed-time bound.
                budget-=budget%100;
                if(budget<=0)return null;
                lastGeneration=challenge.Generation;lastExpiry=challenge.LeaseExpiresUnixNanos;lastLease=challenge.LeaseId;
                return pending=new(challenge,fence,stamp,wall,budget);
            }
        }

        internal TimeSpan Remaining(Pending work,CurrentInstallation? current)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!ReferenceEquals(work,pending)||
                   !TryTime(out var stamp,out var wall))return TimeSpan.Zero;
                if(current?.Fence!=work.Fence||!Within(work,stamp,wall))
                {Invalidate();return TimeSpan.Zero;}
                long nanos=Math.Min(work.Budget-ElapsedNanos(work.StartedAt,stamp),work.Challenge.DeadlineUnixNanos-wall);
                return TimeSpan.FromTicks(nanos/100);
            }
        }

        internal ValidatedAssociation? Complete(Pending work,CurrentInstallation? current,long counter,
            ReadOnlySpan<byte> enrolledSpki,ReadOnlySpan<byte> raw)
        {
            lock(gate)
            {
                if(counter<=0||Remaining(work,current)<=TimeSpan.Zero)return null;
                pending=null;
                var signed=DecodeResponse(trust,work.Challenge,enrolledSpki,raw);
                if(signed is null)return null;
                if(!TryTime(out long stamp,out long wall)||!Within(work,stamp,wall)||
                   signed.Issued>wall||signed.Issued<work.StartedWall-IssuanceToleranceNanos||
                   !Before(wall,signed.Expires)||signed.Expires-signed.Issued>MaximumLeaseNanos)
                {signed.Dispose();return null;}
                return active=new ValidatedAssociation(this,work,counter,Hash(enrolledSpki),signed,handoffKey);
            }
        }

        internal void Reject(Pending work)
        {lock(gate){if(ReferenceEquals(work,pending))Invalidate();}}
        internal void Stop()
        {lock(gate){terminal=true;Invalidate();}}

        // A later adapter must re-read both the held installation and the
        // persisted device counter before consuming these bytes. A new
        // generation, stop or expiry invalidates the association.
        internal SignedAssociation? Take(ValidatedAssociation association,CurrentInstallation? current,long persistedCounter,string persistedKeyPin)
        {
            lock(gate)
            {
                if(!ScopeMatches(current)||!ReferenceEquals(association,active))return null;
                active=null;
                var work=association.Work;
                if(persistedCounter!=association.Counter||persistedKeyPin!=association.DeviceKeyPin||current?.Fence!=work.Fence||
                   !TryTime(out long stamp,out long wall)||!Within(work,stamp,wall)||
                   !Before(wall,association.Expires))
                {association.Dispose();return null;}
                return association.Detach(handoffKey);
            }
        }

        private bool ScopeMatches(CurrentInstallation? current)
        {
            if(terminal)return false;
            if(ReferenceEquals(current?.Scope,scope))return true;
            terminal=true;Invalidate();return false;
        }
        private void Invalidate(){pending=null;active?.Dispose();active=null;}
        private bool TryTime(out long stamp,out long wall)
        {
            stamp=wall=0;
            try
            {
                stamp=time.GetTimestamp();
                if(time.TimestampFrequency<=0||stamp<0||haveClock&&stamp<lastStamp||
                    !Wire.TryUnixNanos(time.GetUtcNow(),out wall))throw new InvalidOperationException();
                haveClock=true;lastStamp=stamp;wallFloor=Math.Max(wallFloor,wall);wall=wallFloor;
                return true;
            }
            catch(Exception){terminal=true;Invalidate();return false;}
        }
        private long ElapsedNanos(long start,long stamp)
        {try{return checked(time.GetElapsedTime(start,stamp).Ticks*100);}catch(Exception){return long.MaxValue;}}
        private bool Within(Pending work,long stamp,long wall)
        {
            long elapsed=ElapsedNanos(work.StartedAt,stamp);
            return stamp>=work.StartedAt&&elapsed>=0&&elapsed<work.Budget&&Before(wall,work.Challenge.DeadlineUnixNanos);
        }
    }

    // No implicit data export, and only one later exact service handoff.
    internal sealed class ValidatedAssociation:IDisposable
    {
        private readonly Session owner;
        private readonly object handoffKey;
        private SignedAssociation? signed;
        internal Pending Work {get;}
        internal long Counter {get;}
        internal string DeviceKeyPin {get;}
        internal long Expires=>signed?.Expires??0;
        internal ValidatedAssociation(Session owner,Pending work,long counter,string keyPin,SignedAssociation signed,object handoffKey)
        {this.owner=owner;Work=work;Counter=counter;DeviceKeyPin=keyPin;this.signed=signed;this.handoffKey=handoffKey;}
        internal SignedAssociation? TakeForCurrentService(CurrentInstallation? current,long persistedCounter,string persistedKeyPin)=>
            owner.Take(this,current,persistedCounter,persistedKeyPin);
        // The private session-held capability prevents direct byte export.
        internal SignedAssociation? Detach(object key)=>ReferenceEquals(key,handoffKey)?Interlocked.Exchange(ref signed,null):null;
        public void Dispose()=>Interlocked.Exchange(ref signed,null)?.Dispose();
        public override string ToString()=>"Private validated enrolled-device association";
    }

    internal sealed class SignedAssociation(byte[] payload,byte[] signature,long issued,long expires):IDisposable
    {
        private byte[] raw=payload,proof=signature;
        internal long Issued {get;}=issued;
        internal long Expires {get;}=expires;
        internal byte[] CopyPayload()=>raw.ToArray();
        internal byte[] CopySignature()=>proof.ToArray();
        public void Dispose(){CryptographicOperations.ZeroMemory(raw);CryptographicOperations.ZeroMemory(proof);raw=[];proof=[];}
        public override string ToString()=>"Private controller-signed enrollment association";
    }

    private static bool ValidId(string? value)=>value is {Length:36}&&Guid.TryParseExact(value,"D",out var id)&&
        id!=Guid.Empty&&id.ToString("D")==value;
    private static bool ValidDigest(string? v)=>FullDeviceServiceIdentityPolicy.ValidSha256(v)&&v!.Any(c=>c!='0');
    private static string Hash(ReadOnlySpan<byte> bytes)=>Convert.ToHexStringLower(SHA256.HashData(bytes));
    private static bool ValidScope(Wire.ScopeFields? s)=>s is not null&&s.ServiceName==ManagedFullDeviceAuthorization.ServiceName&&
        s.PipeName==ManagedFullDeviceAuthorization.PipeName&&s.ProcessId>4&&ValidId(s.InstanceId)&&ValidId(s.DeviceId)&&
        s.InstanceId!=s.DeviceId&&ValidDigest(s.ArtifactSha256)&&ValidDigest(s.BrokerScopeSha256)&&s.ArtifactSha256!=s.BrokerScopeSha256;
    internal static bool ValidOrigin(string? origin)
    {
        if(origin is not {Length:>=12 and <=262}||!origin.StartsWith("https://",StringComparison.Ordinal)||
           !origin.EndsWith("/",StringComparison.Ordinal))return false;
        string host=origin[8..^1];
        return host.Length is >=3 and <=253&&host.Contains('.')&&!IPAddress.TryParse(host,out _)&&
            host.Split('.').All(label=>label.Length is >=1 and <=63&&label[0]!='-'&&label[^1]!='-'&&
                label.All(c=>c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))&&
            Uri.TryCreate(origin,UriKind.Absolute,out var uri)&&uri.AbsoluteUri==origin;
    }
    private static bool ValidChallenge(Challenge? c)=>c is not null&&ValidScope(c.Scope)&&ValidOrigin(c.ControlOrigin)&&
        ValidId(c.Nonce)&&ValidId(c.LeaseId)&&c.Generation>0&&c.Families is 1 or 2&&c.LeaseExpiresUnixNanos>MarginNanos&&
        c.DeadlineUnixNanos>0&&c.DeadlineUnixNanos<=c.LeaseExpiresUnixNanos-MarginNanos;
    private static bool FenceMatches(Challenge c,Health.LeaseFence f)=>c.LeaseId==f.LeaseId.ToString("D")&&
        c.Generation==f.Generation&&c.Families==(int)f.Families&&
        Wire.TryUnixNanos(f.ExpiresUtc,out long expiry)&&c.LeaseExpiresUnixNanos==expiry;
    private static bool Before(long wall,long deadline)=>wall<deadline-deadline%100;

    private static T? ParseCanonical<T>(ReadOnlySpan<byte> raw,int maximum) where T:class
    {
        if(raw.Length is 0||raw.Length>maximum)return null;
        try
        {
            var value=JsonSerializer.Deserialize<T>(raw,Options);
            return value is not null&&JsonSerializer.SerializeToUtf8Bytes(value,Options).AsSpan().SequenceEqual(raw)?value:null;
        }
        catch(Exception){return null;}
    }
    internal static Challenge? DecodeChallenge(ReadOnlySpan<byte> raw)
    {
        var c=ParseCanonical<Challenge>(raw,MaximumChallengeBytes);
        return ValidChallenge(c)?c:null;
    }
    internal static byte[] CanonicalClaim(Challenge challenge,long counter)
    {
        if(!ValidChallenge(challenge)||counter<=0)throw new ArgumentException("Private association claim unavailable.");
        return JsonSerializer.SerializeToUtf8Bytes(new Claim(challenge.Scope.DeviceId,counter,challenge),Options);
    }
    internal static byte[] CanonicalRequest(Challenge challenge,long counter,ReadOnlySpan<byte> signature)
    {
        if(!ValidChallenge(challenge)||counter<=0||signature.Length!=64)throw new ArgumentException("Private association claim unavailable.");
        return JsonSerializer.SerializeToUtf8Bytes(new RequestFrame(challenge.Scope.DeviceId,counter,challenge,Encode(signature)),Options);
    }
    internal static byte[]? SignRequest(Challenge challenge,long counter,ECDsa device)
    {
        byte[]? body=null,message=null,proof=null;
        try
        {
            body=CanonicalClaim(challenge,counter);
            message=new byte[RequestDomain.Length+body.Length];
            RequestDomain.CopyTo(message,0);body.CopyTo(message,RequestDomain.Length);
            proof=device.SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var frame=CanonicalRequest(challenge,counter,proof);
            if(frame.Length>MaximumRequestBytes){CryptographicOperations.ZeroMemory(frame);return null;}
            return frame;
        }
        catch(Exception){return null;}
        finally
        {
            if(body is not null)CryptographicOperations.ZeroMemory(body);
            if(message is not null)CryptographicOperations.ZeroMemory(message);
            if(proof is not null)CryptographicOperations.ZeroMemory(proof);
        }
    }

    private static SignedAssociation? DecodeResponse(Trust trust,Challenge expected,ReadOnlySpan<byte> deviceSpki,ReadOnlySpan<byte> raw)
    {
        byte[]? payload=null,signature=null,reportedKey=null;
        bool accepted=false;
        try
        {
            var outer=ParseCanonical<Envelope>(raw,MaximumResponseBytes);
            if(outer is null||!Decode(outer.Payload,MaximumPayloadBytes,out payload)||
               !Decode(outer.Signature,trust.SignatureBytes,out signature)||signature.Length!=trust.SignatureBytes||
               !trust.Verify(payload,signature))return null;
            var statement=ParseCanonical<Statement>(payload,MaximumPayloadBytes);
            if(statement is null||statement.Version!=1||statement.AuthoritySha256!=trust.ControllerPin||statement.Challenge!=expected||
               !ValidDigest(statement.DeviceKeySha256)||!Decode(statement.DeviceSpki,91,out reportedKey)||
               reportedKey.Length!=91||deviceSpki.Length!=91||
               !CryptographicOperations.FixedTimeEquals(deviceSpki,reportedKey)||Hash(reportedKey)!=statement.DeviceKeySha256||
               statement.IssuedUnixNanos<=0||statement.ExpiresUnixNanos<=statement.IssuedUnixNanos||
               statement.ExpiresUnixNanos>expected.LeaseExpiresUnixNanos)return null;
            using ECDsa publicKey=ECDsa.Create();
            publicKey.ImportSubjectPublicKeyInfo(reportedKey,out int read);
            if(read!=reportedKey.Length||publicKey.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7"||
               !publicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(reportedKey))return null;
            accepted=true;
            return new(payload,signature,statement.IssuedUnixNanos,statement.ExpiresUnixNanos);
        }
        catch(Exception){return null;}
        finally
        {
            if(reportedKey is not null)CryptographicOperations.ZeroMemory(reportedKey);
            if(!accepted)
            {
                if(payload is not null)CryptographicOperations.ZeroMemory(payload);
                if(signature is not null)CryptographicOperations.ZeroMemory(signature);
            }
        }
    }

    private static string Encode(ReadOnlySpan<byte> value)=>Convert.ToBase64String(value).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static bool Decode(string? value,int maximum,out byte[] decoded)
    {
        decoded=[];
        if(value is null||value.Length<2||value.Length>(maximum*4+2)/3||
           value.Any(c=>!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')))return false;
        try
        {
            decoded=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+new string('=',(4-value.Length%4)%4));
            if(decoded.Length is >0&&decoded.Length<=maximum&&Encode(decoded)==value)return true;
            CryptographicOperations.ZeroMemory(decoded);decoded=[];return false;
        }
        catch(FormatException){return false;}
    }

    // No redirects, cookies, proxies, authentication defaults, unsafe TLS
    // override or owner endpoint. Only this fixed relative path is sent.
    private static readonly HttpClient Http=new(new SocketsHttpHandler
    {
        AllowAutoRedirect=false,UseCookies=false,UseProxy=false,Credentials=null,AutomaticDecompression=DecompressionMethods.None,
        ConnectTimeout=TimeSpan.FromSeconds(5),MaxResponseHeadersLength=16
    }){Timeout=Timeout.InfiniteTimeSpan};
    internal static Task<byte[]?> SendAsync(string origin,byte[] frame,TimeSpan remaining,CancellationToken token)=>
        SendCoreAsync(Http,origin,frame,remaining,token);
#if MAVPN_ED25519_VERIFIER_TESTS
    internal static Task<byte[]?> SendFixtureAsync(HttpClient client,string origin,byte[] frame,TimeSpan remaining,CancellationToken token)=>
        SendCoreAsync(client,origin,frame,remaining,token);
#endif
    private static async Task<byte[]?> SendCoreAsync(HttpClient client,string origin,byte[] frame,TimeSpan remaining,CancellationToken token)
    {
        if(!ValidOrigin(origin)||frame.Length is 0 or >MaximumRequestBytes||remaining<=TimeSpan.Zero||
            remaining>TimeSpan.FromSeconds(10))return null;
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(remaining);
        byte[] buffer=new byte[MaximumResponseBytes+1];
        try
        {
            using var request=new HttpRequestMessage(HttpMethod.Post,new Uri(origin+"api/device/health-association"))
            {Content=new ByteArrayContent(frame)};
            request.Content.Headers.ContentType=new MediaTypeHeaderValue("application/json");
            using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
            if(response.StatusCode!=HttpStatusCode.OK||response.Content.Headers.ContentLength is >MaximumResponseBytes||
               response.Content.Headers.ContentType?.MediaType!="application/json"||response.Content.Headers.ContentEncoding.Count!=0)return null;
            using var stream=await response.Content.ReadAsStreamAsync(deadline.Token);
            int read=await stream.ReadAtLeastAsync(buffer,buffer.Length,false,deadline.Token);
            return read is >0 and <=MaximumResponseBytes&&!deadline.IsCancellationRequested?buffer.AsSpan(0,read).ToArray():null;
        }
        catch(Exception){return null;}
        finally{CryptographicOperations.ZeroMemory(buffer);}
    }
}
