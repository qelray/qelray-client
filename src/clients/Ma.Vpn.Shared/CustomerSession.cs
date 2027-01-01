using System.Security.Cryptography;
using System.Text.Json;

namespace Ma.Vpn.Desktop;

internal sealed record Plan(Guid Id, string Name, long Bytes, int Devices,
    string? Summary = null, long? MaxBps = null, bool Recommended = false,
    long? ReducedBps = null, long? FastBytes = null);
internal sealed record Pending(string Action, Guid? PlanId);
internal sealed record AccountProfile(string Name, string? Username, byte[]? Photo)
{
    public override string ToString() => "Account profile";
}
internal sealed record Subscription(Plan? Current, Plan[] Plans, Pending? Pending,
    long? CommittedBytes = null, long? ReservedBytes = null, DateTimeOffset? ResetsAt = null,
    int? ActiveDevices = null, bool AutomaticFree = false, AccountProfile? Profile = null,
    long? InterruptionBytes = null, long? CreditedBytes = null, bool PaidPlansEnabled = false);

internal sealed partial class ManagedDeviceSession
{
    internal const string CustomerOrigin = "https://api.qelray.com";
    internal const string LoginOrigin = "https://auth.qelray.com";
    internal async Task<bool> RegisterBotInviteAsync(string invitation, CancellationToken token)
    {
        if (invitation.Length != 56 || !invitation.StartsWith("TG1.", StringComparison.Ordinal)
            || invitation[47] != '.' || !Decode(invitation[4..47], 32, out byte[] proof)) return false;
        try { return await RegisterAsync(proof, invitation[48..], token); }
        finally { CryptographicOperations.ZeroMemory(proof); }
    }

    internal static Uri LoginUri(string provider, byte[] verifier)
    {
        if (provider is not ("google" or "telegram" or "email") || verifier.Length != 32)
            throw new ArgumentException();
        return new Uri($"{LoginOrigin}/api/device/customer/login/{provider}?challenge={Encode(SHA256.HashData(verifier))}");
    }

    internal async Task<bool> RegisterAsync(byte[] verifier, string? code, CancellationToken token)
    {
        if (verifier.Length != 32 || code is not {Length:8} || !code.All(char.IsAsciiDigit)) return false;
        await localLock.WaitAsync(token);
        try
        {
            using FileStream held = OpenLock();
            if (HasIdentity || new FileInfo(StatePath).LinkTarget is not null) return false;
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string publicKey = Encode(key.ExportSubjectPublicKeyInfo());
            string secret = Encode(verifier);
            string proof = Sign(key,$"Ma.VPN.Customer.Register.v1\n{secret}\n{code}\n{publicKey}\n");
            var origin = new Uri(CustomerOrigin);
            using JsonDocument? result = await Send(origin, "customer/register", new { verifier=secret,code,publicKey,proof },token);
            if (result is null || !ReadIdentityOnly(result.RootElement,true,out Guid device,out _,out _)) return false;
            byte[] privateKey = key.ExportPkcs8PrivateKey();
            try { Save(new State(origin.AbsoluteUri,device,Encode(privateKey),0,Customer:true)); }
            finally { CryptographicOperations.ZeroMemory(privateKey); }
            return true;
        }
        finally { localLock.Release(); }
    }

    internal async Task<Subscription?> SubscriptionAsync(string action, Guid planId, CancellationToken token)
    {
        await localLock.WaitAsync(token);
        try
        {
            using FileStream held = OpenLock();
            State state = Read();
            if (state.Origin != CustomerOrigin + "/" ||
                state.Counter == long.MaxValue) return null;
            long counter = state.Counter + 1;
            string payload = FormattableString.Invariant($"Ma.VPN.Customer.Subscription.v1\n{state.DeviceId:D}\n{counter}\n{action}\n{planId:D}\n");
            string proof = SignCustomerRequest(state,payload);
            Save(state with { Counter=counter });
            using JsonDocument? result = await Send(new Uri(CustomerOrigin),"customer/subscription",
                new { state.DeviceId,counter,action,planId,proof,includeProfile = action == "view" },token);
            Subscription? subscription = result?.Deserialize<Subscription>(JsonSerializerOptions.Web);
            // Persist the new API origin only after a successful signed customer response.
            // A failed exchange still consumes the reserved counter.
            if (!state.Customer && subscription?.Plans != null)
                Save(state with { Origin=CustomerOrigin + "/", Counter=counter, Customer=true });
            return subscription;
        }
        finally { localLock.Release(); }
    }

    private static string SignCustomerRequest(State state, string payload)
    {
        using ECDsa key = ECDsa.Create();
        byte[] raw = Convert.FromBase64String(Padded(state.PrivateKey));
        try
        {
            key.ImportPkcs8PrivateKey(raw,out int read);
            if (read != raw.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new InvalidDataException();
            return Sign(key,payload);
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }
}
