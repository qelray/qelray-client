using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wire=Ma.Vpn.Desktop.ManagedFullDeviceHealthWire;

namespace Ma.Vpn.Desktop;

// Dormant exact codec for Go service/traffic_health_broker.go. No request
// is sent to any pipe here. The enrolled key and global counter remain in
// ManagedDeviceSession; only an already authorized local challenge is signed.
internal static class ManagedFullDeviceHealthBroker
{
    internal const int MaximumRequestBytes=2048,MaximumResponseBytes=4096,P1363Bytes=64;
    internal const string RequestOperation="health-probe",ResponseOperation="health-proof";
    private static readonly byte[] RequestDomain=Encoding.ASCII.GetBytes("Ma.VPN.Device.FullDeviceHealth.v1\0");

    // A session owns the exact Claim object for one pending challenge.
    // The ticket carries the desktop's signed *upper bound* on deadline,
    // not proof that the service already admitted the request.
    internal sealed class Claim(Wire.Ticket requested)
    {
        internal Wire.Ticket Requested {get;}=requested;
        internal long Counter=>Requested.BrokerCounter;
        public override string ToString()=>"Private full-device health claim";
    }

    internal delegate byte[] SignP256(ReadOnlySpan<byte> exactDomainAndClaim);

    internal sealed class SignedRequest(Claim claim,byte[] canonicalFrame):IDisposable
    {
        internal Claim Claim {get;}=claim;
        internal long Counter=>Claim.Counter;
        private byte[] frame=canonicalFrame;
        internal byte[] CopyFrame()=>frame.ToArray();
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(frame);
            frame=[];
        }
        public override string ToString()=>"Private signed full-device health request";
    }

    internal sealed class ProofBytes(Wire.Ticket ticket,byte[] evidence,byte[] signature):IDisposable
    {
        internal Wire.Ticket Ticket {get;}=ticket;
        internal byte[] Evidence {get;}=evidence;
        internal byte[] Signature {get;}=signature;
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(Evidence);
            CryptographicOperations.ZeroMemory(Signature);
        }
        public override string ToString()=>"Private full-device proof bytes";
    }

    // Only the trusted identity session supplies this signer after matching
    // enrolled device + approved origin and persisting the reserved counter.
    // No generic signing interface is exposed to IPC or UI paths.
    internal static SignedRequest? SignClaim(Claim claim,SignP256 signer)
    {
        if(claim is null||signer is null||!Wire.ValidTicket(claim.Requested))return null;
        byte[]? body=null,message=null,proof=null;
        try
        {
            body=CanonicalClaim(claim);
            message=new byte[RequestDomain.Length+body.Length];
            RequestDomain.CopyTo(message,0);body.CopyTo(message,RequestDomain.Length);
            proof=signer(message);
            if(proof is not {Length:P1363Bytes})return null;
            var frame=CanonicalRequest(claim,proof);
            if(frame.Length>MaximumRequestBytes)
            {CryptographicOperations.ZeroMemory(frame);return null;}
            return new(claim,frame);
        }
        catch(Exception){return null;}
        finally
        {
            if(body is not null)CryptographicOperations.ZeroMemory(body);
            if(message is not null)CryptographicOperations.ZeroMemory(message);
            if(proof is not null)CryptographicOperations.ZeroMemory(proof);
        }
    }

    // Canonical compact Go JSON exactly: operation, deviceId, counter,
    // seven-field scope, nonce, leaseId, generation, expiry, deadline,
    // budget, families. The signature covers this claim WITHOUT proof.
    internal static byte[] CanonicalClaim(Claim claim)=>WriteRequest(claim,null);
    internal static byte[] CanonicalRequest(Claim claim,ReadOnlySpan<byte> signature)
    {
        if(signature.Length!=P1363Bytes)throw new ArgumentException("Invalid private P-256 proof.");
        return WriteRequest(claim,Encode(signature));
    }

    private static byte[] WriteRequest(Claim claim,string? proof)
    {
        var t=claim.Requested;
        if(!Wire.ValidTicket(t))throw new ArgumentException("Invalid private health claim.");
        using var buffer=new MemoryStream();
        using(var json=new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();json.WriteString("operation",RequestOperation);
            json.WriteString("deviceId",t.Scope.DeviceId);json.WriteNumber("counter",t.BrokerCounter);
            Wire.WriteScope(json,t.Scope);json.WriteString("nonce",t.Nonce);
            json.WriteString("leaseId",t.LeaseId);json.WriteNumber("generation",t.Generation);
            json.WriteNumber("leaseExpiresUnixNanos",t.LeaseExpiresUnixNanos);json.WriteNumber("deadlineUnixNanos",t.DeadlineUnixNanos);
            json.WriteNumber("budgetNanos",t.BudgetNanos);json.WriteNumber("families",(int)t.Families);
            if(proof is not null)json.WriteString("proof",proof);
            json.WriteEndObject();
        }
        return buffer.ToArray();
    }

    // The authenticated service returns one envelope, not a separate raw
    // evidence frame. Only its deadline may be reduced from the signed
    // request. Rebuild the exact permissible positive response and compare
    // bounded copied UTF8, including all ticket/evidence fields, order,
    // canonical integer notation and base64url signature. This is NOT
    // live health: independently verify Ed25519 over the extracted exact
    // proof, then the wire Session must still check its fresh scope, current
    // counter/lease and original monotonic deadline before accepting health.
    internal static ProofBytes? DecodeProofResponse(Claim claim,ReadOnlySpan<byte> raw,Wire.SignatureTrust trust)
    {
        if(claim is null||trust is null||!Wire.ValidTicket(claim.Requested)||raw.Length is 0 or >MaximumResponseBytes)return null;
        var copy=raw.ToArray();
        byte[]? signature=null,evidence=null,canonical=null;
        bool accepted=false;
        try
        {
            using var parsed=JsonDocument.Parse(copy,new JsonDocumentOptions{MaxDepth=5});
            var root=parsed.RootElement;
            if(root.ValueKind!=JsonValueKind.Object||
               !root.TryGetProperty("ticket",out var returned)||returned.ValueKind!=JsonValueKind.Object||
               !returned.TryGetProperty("deadlineUnixNanos",out var deadlineNode)||deadlineNode.ValueKind!=JsonValueKind.Number||
               !deadlineNode.TryGetInt64(out var deadline)||deadline>claim.Requested.DeadlineUnixNanos||
               !root.TryGetProperty("signature",out var proof)||proof.ValueKind!=JsonValueKind.String||
               !TryDecode(proof.GetString(),out signature))return null;
            var ticket=claim.Requested with {DeadlineUnixNanos=deadline};
            if(!Wire.ValidTicket(ticket))return null;
            evidence=Wire.CanonicalEvidence(ticket);
            if(evidence.Length>Wire.MaximumEvidenceBytes)return null;
            canonical=CanonicalResponse(ticket,evidence,signature);
            if(!CryptographicOperations.FixedTimeEquals(copy,canonical)||!trust.VerifyCanonical(ticket,evidence,signature))return null;
            accepted=true;
            return new(ticket,evidence,signature);
        }
        catch(Exception){return null;}
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
            if(canonical is not null)CryptographicOperations.ZeroMemory(canonical);
            if(!accepted)
            {
                if(signature is not null)CryptographicOperations.ZeroMemory(signature);
                if(evidence is not null)CryptographicOperations.ZeroMemory(evidence);
            }
        }
    }

    // Canonical envelope helper for exact fixture/decoder equality only.
    // No acceptance or signing occurs here.
    internal static byte[] CanonicalResponse(Wire.Ticket ticket,ReadOnlySpan<byte> evidence,ReadOnlySpan<byte> signature)
    {
        if(!Wire.ValidTicket(ticket)||evidence.Length is 0 or >Wire.MaximumEvidenceBytes||
            signature.Length!=Wire.Ed25519SignatureBytes)throw new ArgumentException("Invalid private health response.");
        using var buffer=new MemoryStream();
        using(var json=new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();json.WriteString("operation",ResponseOperation);Wire.WriteTicket(json,ticket);
            json.WritePropertyName("evidence");json.WriteRawValue(evidence,skipInputValidation:false);
            json.WriteString("signature",Encode(signature));json.WriteEndObject();
        }
        return buffer.ToArray();
    }

    private static string Encode(ReadOnlySpan<byte> value)=>Convert.ToBase64String(value).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static bool TryDecode(string? value,out byte[] decoded)
    {
        decoded=[];
        if(value is not {Length:86}||value.Any(c=>!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')))return false;
        try
        {
            decoded=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+"==");
            if(decoded.Length==Wire.Ed25519SignatureBytes&&Encode(decoded)==value)return true;
            CryptographicOperations.ZeroMemory(decoded);decoded=[];return false;
        }
        catch(FormatException){return false;}
    }
}
