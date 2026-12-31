using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ma.Vpn.Desktop;

// Only the empty HTTPS root probe can try other addresses. The caller
// retains TLS host validation and sends its signed request exactly once.
internal static class WindowsControlTransport
{
    private const int MaximumAddresses = 3;
    private static readonly TimeSpan AddressTimeout = TimeSpan.FromSeconds(2);

    internal static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(8), ConnectCallback = ConnectAsync
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token)
    {
        DnsEndPoint endpoint = context.DnsEndPoint;
        IPAddress[] addresses = await ResolveAsync(endpoint, token).ConfigureAwait(false);
        IPAddress[] candidates = addresses.Distinct().Take(MaximumAddresses).ToArray();
        if (candidates.Length == 1)
            return await OpenAsync(new IPEndPoint(candidates[0], endpoint.Port), token).ConfigureAwait(false);
        var root = new UriBuilder(Uri.UriSchemeHttps, endpoint.Host, endpoint.Port, "/");
        IPAddress selected = await SelectAsync(candidates, (ip, ct) => ProbeAsync(root.Uri, ip, ct), token)
            .ConfigureAwait(false);
        return await OpenAsync(new IPEndPoint(selected, endpoint.Port), token).ConfigureAwait(false);
    }

    private sealed record SwitchPins(string? Host, string[]? Control);

    private static async Task<IPAddress[]> ResolveAsync(DnsEndPoint endpoint, CancellationToken token)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Ma.Vpn.KillSwitch.json");
        try
        {
            await using FileStream file = File.OpenRead(path);
            if (file.Length is < 1 or > 16384) throw new InvalidDataException();
            using var reader = new StreamReader(file);
            string plan = await reader.ReadToEndAsync(token).ConfigureAwait(false);
            return ParsePins(plan, endpoint);
        }
        catch (FileNotFoundException)
        {
            return await Dns.GetHostAddressesAsync(endpoint.Host, token).ConfigureAwait(false);
        }
    }

    internal static IPAddress[] ParsePins(string plan, DnsEndPoint endpoint)
    {
        SwitchPins? pins = JsonSerializer.Deserialize<SwitchPins>(plan);
        if (endpoint.Port != 443 || pins?.Control is not { Length: >= 1 and <= MaximumAddresses } ||
            !string.Equals(endpoint.Host, pins.Host, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        var addresses = new List<IPAddress>();
        foreach (string raw in pins.Control)
        {
            if (!IPAddress.TryParse(raw, out IPAddress? ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
                raw != ip.ToString() || IPAddress.IsLoopback(ip) || addresses.Contains(ip))
                throw new InvalidDataException();
            addresses.Add(ip);
        }
        return addresses.ToArray();
    }

    internal static async Task<IPAddress> SelectAsync(IPAddress[] addresses,
        Func<IPAddress, CancellationToken, Task<HttpStatusCode>> probe, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        IPAddress[] candidates = addresses.Distinct().Take(MaximumAddresses).ToArray();
        for (int i = 0; i < candidates.Length; i++)
        {
            bool more = i + 1 < candidates.Length;
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            attempt.CancelAfter(AddressTimeout);
            try
            {
                HttpStatusCode status = await probe(candidates[i], attempt.Token).ConfigureAwait(false);
                attempt.Token.ThrowIfCancellationRequested();
                if (status != HttpStatusCode.NotFound) throw new HttpRequestException("Unexpected control root response");
                return candidates[i];
            }
            catch (OperationCanceledException) when (more && !token.IsCancellationRequested && attempt.IsCancellationRequested) { }
            catch (HttpRequestException error) when (more && !token.IsCancellationRequested &&
                error.HttpRequestError == HttpRequestError.ConnectionError && error.InnerException is SocketException) { }
        }
        throw new HttpRequestException("No control address");
    }

    private static async Task<HttpStatusCode> ProbeAsync(Uri root, IPAddress address, CancellationToken token)
    {
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ConnectCallback = (_, ct) => OpenAsync(new IPEndPoint(address, root.Port), ct)
        };
        using var client = new HttpClient(handler, disposeHandler: false);
        using HttpResponseMessage response = await client.GetAsync(root, HttpCompletionOption.ResponseHeadersRead, token)
            .ConfigureAwait(false);
        return response.StatusCode;
    }

    internal static async ValueTask<Stream> OpenAsync(IPEndPoint endpoint, CancellationToken token)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.NoDelay = true;
            await socket.ConnectAsync(endpoint, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}

internal sealed class PilotDiagnosticBudget
{
    private int routine,renewals,recovery;

    internal bool TryRecord(string category)=>category switch
    {
        "engine renewal acknowledged"=>Take(ref renewals,96),
        "browser forwarding paused" or "browser forwarding resumed" or "restore requested" or
        "restore verified" or "restore refused" or "engine disconnected" or "engine startup verified"=>Take(ref recovery,32),
        _=>Take(ref routine,128)
    };

    private static bool Take(ref int count,int limit)
    {
        int current=Volatile.Read(ref count);
        while(current<limit)
        {
            int observed=Interlocked.CompareExchange(ref count,current+1,current);
            if(observed==current)return true;
            current=observed;
        }
        return false;
    }
}

// Managed identity client. Windows keeps only DPAPI-protected identity state; no lease/profile is persisted.
internal sealed partial class ManagedDeviceSession
{
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private readonly string directory;
    private readonly SemaphoreSlim localLock = new(1, 1);
    private static readonly HttpClient Http = OperatingSystem.IsWindows()
        ? WindowsControlTransport.CreateClient()
        : new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            { Timeout = TimeSpan.FromSeconds(10) };
    // Explicit, bounded pilot diagnostics. Never output identifiers, origins,
    // proofs, request/response bodies, profiles, or exception messages.
    private static readonly bool PilotDiagnostics = Environment.GetEnvironmentVariable("MAVPN_MANAGED_DIAGNOSTICS")=="1";
    private static readonly PilotDiagnosticBudget DiagnosticBudget=new();
    internal static void Diagnostic(string category)
    {
        if(!PilotDiagnostics||!DiagnosticBudget.TryRecord(category))return;
        try{Console.Error.WriteLine($"MAVPN-DIAG {DateTimeOffset.UtcNow:O} {category}");}
        catch(IOException){}
    }
    private sealed record State(string Origin, Guid DeviceId, string PrivateKey, long Counter, bool Customer = false);
    private sealed record Enrollment(Guid InviteId, string Secret, string PublicKey, string Proof);
    private sealed record SignedStatus(Guid DeviceId, long Counter, string Proof);
    private string StatePath => Path.Combine(directory, OperatingSystem.IsWindows() ? "identity.dat" : "identity.json");
    public bool HasIdentity => File.Exists(StatePath);
    internal string? AssignedRegion { get; private set; }
    internal bool ReadyToConnect { get; private set; }
    internal bool LastCheckTransient { get; private set; }
    public ManagedDeviceSession() : this(OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MaVPN.ManagedIdentity")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mavpn-managed")) { }
    private readonly HttpClient transport = Http;
    internal ManagedDeviceSession(string directory) => this.directory = directory;
    internal ManagedDeviceSession(string directory, HttpClient transport) : this(directory) => this.transport = transport;

#if !ANDROID && !CUSTOMER_CLIENT_ONLY
    // Full-device service handoff: the desktop retains the DPAPI identity
    // and only produces a bounded signed envelope. The privileged service
    // owns the HTTPS response and verifies the lease itself. No profile or
    // private key is exported through this operation.
    internal sealed class BrokerEnvelope(string operation, Guid deviceId, long counter, string proof)
    {
        internal string Operation { get; } = operation;
        internal Guid DeviceId { get; } = deviceId;
        internal long Counter { get; } = counter;
        internal string Proof { get; } = proof;
        public override string ToString() => "Managed signed broker envelope";
    }

    internal async Task<BrokerEnvelope?> PrepareBrokerEnvelopeAsync(
        string approvedOrigin, string operation, CancellationToken token)
    {
        if (operation is not ("status" or "lease") || !TryOrigin(approvedOrigin, out var approved)) return null;
        await localLock.WaitAsync(token);
        try
        {
            using var held = OpenLock();
            var state = Read();
            if (state.Counter == long.MaxValue || !TryOrigin(state.Origin, out var origin) ||
                !string.Equals(origin!.AbsoluteUri, approved!.AbsoluteUri, StringComparison.Ordinal)) return null;
            var next = state with { Counter = state.Counter + 1 };
            using var key = ECDsa.Create();
            var raw = Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw, out var read);
                if (read != raw.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return null;
                var kind = operation == "status" ? "Status" : "Lease";
                var proof = Sign(key, $"Ma.VPN.Device.{kind}.v1\n{state.DeviceId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n");
                token.ThrowIfCancellationRequested();
                // Reserve the counter before releasing the signed envelope;
                // failed local IPC must not cause a replay.
                Save(next);
                return new BrokerEnvelope(operation, state.DeviceId, next.Counter, proof);
            }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
        finally { localLock.Release(); }
    }

    // Dormant health operation, intentionally not a status/lease envelope
    // and not exposed to any pipe dispatcher. Reserve from the EXACT
    // existing device state under the same cross-process lock before the
    // enrolled key signs the canonical domain-separated local challenge.
    // Even a refused/late/signing-failed challenge consumes this reservation.
    internal async Task<ManagedFullDeviceHealthBroker.SignedRequest?> PrepareHealthBrokerRequestAsync(
        string approvedOrigin,ManagedFullDeviceHealthWire.Session health,
        ManagedFullDeviceHealthWire.AuthenticatedScope? current,ManagedFullDeviceTrafficHealth.LeaseFence? fence,
        CancellationToken token)
    {
        if(current is null||health is null||!TryOrigin(approvedOrigin,out var approved))return null;
        bool entered=false;
        ManagedFullDeviceHealthBroker.Claim? claim=null;
        ManagedFullDeviceHealthBroker.SignedRequest? request=null;
        try
        {
            await localLock.WaitAsync(token);entered=true;
            using var held=OpenLock();
            var state=Read();
            if(state.Counter==long.MaxValue||state.DeviceId.ToString("D")!=current.Fields.DeviceId||
               !TryOrigin(state.Origin,out var origin)||
               !string.Equals(origin!.AbsoluteUri,approved!.AbsoluteUri,StringComparison.Ordinal))return null;
            var next=state with {Counter=state.Counter+1};
            using var key=ECDsa.Create();
            var raw=Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw,out var read);
                if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return null;
                token.ThrowIfCancellationRequested();
                // Persist first, before generating/signing any challenge.
                // No attempt can reuse a counter after this point.
                Save(next);
                claim=health.BeginBrokerClaim(current,fence,state.DeviceId,next.Counter);
                if(claim is null)return null;
                token.ThrowIfCancellationRequested();
                request=ManagedFullDeviceHealthBroker.SignClaim(claim,
                    exact=>key.SignData(exact,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
                if(request is null||token.IsCancellationRequested||!health.IsCurrentBrokerClaim(current,fence,claim))
                {
                    request?.Dispose();health.RejectBrokerClaim(current,fence,claim);return null;
                }
                return request;
            }
            finally{CryptographicOperations.ZeroMemory(raw);}
        }
        catch(Exception)
        {
            request?.Dispose();health.RejectBrokerClaim(current,fence,claim);return null;
        }
        finally{if(entered)localLock.Release();}
    }

    // Reacquire the protected identity state while accepting the reply.
    // A later status/lease/health reservation, device/origin change or
    // lost current association makes the response stale even if signed.
    // Caller supplies the freshly authenticated held service scope/fence;
    // no transport is implemented or invoked by this method.
    internal async Task<bool> CompleteHealthBrokerResponseAsync(string approvedOrigin,
        ManagedFullDeviceHealthWire.Session health,ManagedFullDeviceHealthWire.AuthenticatedScope? current,
        ManagedFullDeviceTrafficHealth.LeaseFence? fence,ManagedFullDeviceHealthBroker.SignedRequest request,
        ReadOnlyMemory<byte> response,CancellationToken token)
    {
        if(health is null||request is null)return false;
        if(current is null||!TryOrigin(approvedOrigin,out var approved)||
           response.Length is 0 or >ManagedFullDeviceHealthBroker.MaximumResponseBytes)
        {health.RejectBrokerClaim(current,fence,request.Claim);return false;}
        bool entered=false;
        byte[] copy=response.ToArray();
        try
        {
            await localLock.WaitAsync(token);entered=true;
            using var held=OpenLock();
            var state=Read();
            if(state.DeviceId.ToString("D")!=current.Fields.DeviceId||state.Counter!=request.Counter||
               !TryOrigin(state.Origin,out var origin)||
               !string.Equals(origin!.AbsoluteUri,approved!.AbsoluteUri,StringComparison.Ordinal))
            {health.RejectBrokerClaim(current,fence,request.Claim);return false;}
            token.ThrowIfCancellationRequested();
            var accepted=health.CompleteBrokerResponse(current,fence,request.Claim,state.Counter,copy);
            // A cancellation during independent signature verification
            // cannot leave a positive health display eligible.
            if(token.IsCancellationRequested){health.LoseService();return false;}
            return accepted;
        }
        catch(Exception)
        {health.RejectBrokerClaim(current,fence,request.Claim);return false;}
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
            if(entered)localLock.Release();
        }
    }

    // Dormant opt-in association request. The caller must be the future
    // verified held-service adapter: observe supplies a freshly authenticated
    // scope and active installed lease each time, never an old wire ACK.
    // Association issuance is not a lease request, and there is no fallback.
    internal Task<ManagedFullDeviceAssociation.ValidatedAssociation?> RequestFullDeviceAssociationAsync(
        ManagedFullDeviceAssociation.Session association,ReadOnlyMemory<byte> challenge,
        Func<ManagedFullDeviceAssociation.CurrentInstallation?> observe,CancellationToken token)=>
        RequestFullDeviceAssociationCoreAsync(association,challenge,observe,ManagedFullDeviceAssociation.SendAsync,token);
#if MAVPN_ED25519_VERIFIER_TESTS
    internal Task<ManagedFullDeviceAssociation.ValidatedAssociation?> RequestFullDeviceAssociationFixtureAsync(
        ManagedFullDeviceAssociation.Session association,ReadOnlyMemory<byte> challenge,
        Func<ManagedFullDeviceAssociation.CurrentInstallation?> observe,HttpClient fake,CancellationToken token)=>
        RequestFullDeviceAssociationCoreAsync(association,challenge,observe,
            (origin,frame,remaining,ct)=>ManagedFullDeviceAssociation.SendFixtureAsync(fake,origin,frame,remaining,ct),token);
#endif
    private async Task<ManagedFullDeviceAssociation.ValidatedAssociation?> RequestFullDeviceAssociationCoreAsync(
        ManagedFullDeviceAssociation.Session association,ReadOnlyMemory<byte> challenge,
        Func<ManagedFullDeviceAssociation.CurrentInstallation?> observe,
        Func<string,byte[],TimeSpan,CancellationToken,Task<byte[]?>> send,CancellationToken token)
    {
        if(association is null||observe is null||token.IsCancellationRequested||
           challenge.Length is 0 or >ManagedFullDeviceAssociation.MaximumChallengeBytes)return null;
        ManagedFullDeviceAssociation.Pending? work=null;
        ManagedFullDeviceAssociation.ValidatedAssociation? result=null;
        byte[]? frame=null,spki=null,response=null;
        long counter=0;
        bool entered=false;
        using var requestDeadline=CancellationTokenSource.CreateLinkedTokenSource(token);
        try
        {
            work=association.Begin(observe(),challenge.Span);
            if(work is null)return null;
            var initialRemaining=association.Remaining(work,observe());
            if(initialRemaining<=TimeSpan.Zero)return null;
            requestDeadline.CancelAfter(initialRemaining);
            var ct=requestDeadline.Token;
            await localLock.WaitAsync(ct);entered=true;
            using(var held=OpenLock())
            {
                var state=Read();
                if(state.Counter==long.MaxValue||state.DeviceId.ToString("D")!=work.Challenge.Scope.DeviceId||
                   state.Origin!=association.Origin||association.Remaining(work,observe())<=TimeSpan.Zero)return null;
                using var key=ECDsa.Create();
                byte[] raw=Convert.FromBase64String(Padded(state.PrivateKey));
                try
                {
                    key.ImportPkcs8PrivateKey(raw,out int read);
                    if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return null;
                    spki=key.ExportSubjectPublicKeyInfo();
                    if(spki.Length!=91)return null;
                    ct.ThrowIfCancellationRequested();
                    counter=state.Counter+1;
                    // Reserve the exact shared identity counter durably
                    // before signing or sending. Refusal/lost response
                    // spends this attempt and cannot retry it.
                    Save(state with{Counter=counter});
                    frame=ManagedFullDeviceAssociation.SignRequest(work.Challenge,counter,key);
                }
                finally{CryptographicOperations.ZeroMemory(raw);}
            }
            localLock.Release();entered=false;
            TimeSpan remaining=association.Remaining(work,observe());
            if(frame is null||remaining<=TimeSpan.Zero||ct.IsCancellationRequested)return null;
            response=await send(association.Origin,frame,remaining,ct);
            if(response is null||ct.IsCancellationRequested)return null;
            // Another status/lease/health/association reservation or an
            // identity rotation while HTTPS was in flight makes old replies
            // ineligible. Reopen protected state and match exact key bytes.
            await localLock.WaitAsync(ct);entered=true;
            using(var held=OpenLock())
            {
                var state=Read();
                if(state.Counter!=counter||state.DeviceId.ToString("D")!=work.Challenge.Scope.DeviceId||
                   state.Origin!=association.Origin)return null;
                using var key=ECDsa.Create();
                var raw=Convert.FromBase64String(Padded(state.PrivateKey));
                try
                {
                    key.ImportPkcs8PrivateKey(raw,out int read);
                    if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7"||
                       !CryptographicOperations.FixedTimeEquals(spki,key.ExportSubjectPublicKeyInfo()))return null;
                }
                finally{CryptographicOperations.ZeroMemory(raw);}
                ct.ThrowIfCancellationRequested();
                result=association.Complete(work,observe(),counter,spki,response);
                if(ct.IsCancellationRequested){result?.Dispose();result=null;}
                return result;
            }
        }
        catch(Exception){result?.Dispose();return null;}
        finally
        {
            if(result is null&&work is not null)association.Reject(work);
            if(frame is not null)CryptographicOperations.ZeroMemory(frame);
            if(spki is not null)CryptographicOperations.ZeroMemory(spki);
            if(response is not null)CryptographicOperations.ZeroMemory(response);
            if(entered)localLock.Release();
        }
    }

    // Future service handoff remains separate: check the latest protected
    // counter and exact enrolled device/origin before consuming the
    // one-use validated association; no live IPC caller is implemented.
    internal async Task<ManagedFullDeviceAssociation.SignedAssociation?> TakeFullDeviceAssociationAsync(
        string approvedOrigin,ManagedFullDeviceAssociation.ValidatedAssociation association,
        Func<ManagedFullDeviceAssociation.CurrentInstallation?> observe,CancellationToken token)
    {
        if(association is null||observe is null||!ManagedFullDeviceAssociation.ValidOrigin(approvedOrigin))return null;
        bool entered=false;
        try
        {
            await localLock.WaitAsync(token);entered=true;
            using var held=OpenLock();
            var state=Read();
            if(state.Counter!=association.Counter||state.Origin!=approvedOrigin||state.Origin!=association.Work.Challenge.ControlOrigin||
               state.DeviceId.ToString("D")!=association.Work.Challenge.Scope.DeviceId)return null;
            token.ThrowIfCancellationRequested();
            string keyPin;
            using(var key=ECDsa.Create())
            {
                var raw=Convert.FromBase64String(Padded(state.PrivateKey));
                try
                {
                    key.ImportPkcs8PrivateKey(raw,out int read);
                    if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return null;
                    keyPin=Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
                }
                finally{CryptographicOperations.ZeroMemory(raw);}
            }
            var result=association.TakeForCurrentService(observe(),state.Counter,keyPin);
            if(token.IsCancellationRequested){result?.Dispose();return null;}
            return result;
        }
        catch(Exception){return null;}
        finally{association.Dispose();if(entered)localLock.Release();}
    }

#endif
    internal async Task<bool> EnrollAsync(string? controlOrigin, string? code, CancellationToken token)
    {
        if (!TryOrigin(controlOrigin, out var origin) || code is not { Length:80 } ||
            code[36] != '.' || !Guid.TryParseExact(code[..36], "D", out var invite) || invite == Guid.Empty ||
            !Decode(code[37..], 32, out var secretBytes)) return false;
        CryptographicOperations.ZeroMemory(secretBytes);
        await localLock.WaitAsync(token);
        try
        {
            using var held = OpenLock();
            if (HasIdentity || new FileInfo(StatePath).LinkTarget is not null) return false;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var publicKey = Encode(key.ExportSubjectPublicKeyInfo());
            var secret = code[37..];
            var proof = Sign(key, $"Ma.VPN.Device.Enroll.v1\n{invite:D}\n{secret}\n{publicKey}\n");
            using var response = await Send(origin!, "enroll", new Enrollment(invite, secret, publicKey, proof), token);
            if (response is null || !ReadIdentityOnly(response.RootElement, true, out var device, out _, out _)) return false;
            var privateKey = key.ExportPkcs8PrivateKey();
            try { Save(new(origin!.AbsoluteUri, device, Encode(privateKey), 0)); }
            finally { CryptographicOperations.ZeroMemory(privateKey); }
            return true;
        }
        finally { localLock.Release(); }
    }

    internal async Task<bool> CheckAsync(CancellationToken token)
    {
        await localLock.WaitAsync(token);
        try
        {
            AssignedRegion = null;
            ReadyToConnect = false;
            LastCheckTransient = false;
            using var held = OpenLock();
            var state = Read();
            if (state.Counter == long.MaxValue || !TryOrigin(state.Origin, out var origin)) return false;
            var next = state with { Counter = state.Counter + 1 };
            // Persist the next unused counter before the request. A lost response never reuses it.
            using var key = ECDsa.Create();
            var raw = Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw, out var read);
                if (read != raw.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return false;
                var proof = Sign(key, $"Ma.VPN.Device.Status.v1\n{state.DeviceId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n");
                Save(next);
                var started=Stopwatch.GetTimestamp();
                using var response = await Send(origin!, state.Customer ? "customer/status" : "status", new SignedStatus(state.DeviceId, next.Counter, proof), token,
                    status => {LastCheckTransient = status is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests || (int)status >= 500;Diagnostic($"status HTTP={(int)status} elapsedMs={(long)Stopwatch.GetElapsedTime(started).TotalMilliseconds}");});
                if (response is null || !ReadIdentityOnly(response.RootElement, false, out _, out var region, out var ready))
                {Diagnostic("status response unavailable or invalid");return false;}
                AssignedRegion = region;
                ReadyToConnect = ready;
                Diagnostic(ready?"status ready":region is null?"status unassigned":"status pending");
                return true;
            }
            catch(HttpRequestException) { LastCheckTransient=true; Diagnostic("status transport unavailable");return false; }
            catch(OperationCanceledException) when(!token.IsCancellationRequested) { LastCheckTransient=true; Diagnostic("status timeout");return false; }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
        finally { localLock.Release(); }
    }

    internal async Task<ManagedLease?> AcquireLeaseAsync(CancellationToken token)
    {
        await localLock.WaitAsync(token);
        try
        {
            ReadyToConnect = false;
            using var held = OpenLock();
            var state = Read();
            if (state.Counter == long.MaxValue || !TryOrigin(state.Origin, out var origin)) return null;
            var next = state with { Counter = state.Counter + 1 };
            using var key = ECDsa.Create();
            var raw = Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw, out var read);
                if (read != raw.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return null;
                var proof = Sign(key, $"Ma.VPN.Device.Lease.v1\n{state.DeviceId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n");
                Save(next);
                var started = Stopwatch.GetTimestamp();
                Diagnostic("lease requested");
                using var response = await Send(origin!, state.Customer ? "customer/lease" : "lease", new SignedStatus(state.DeviceId, next.Counter, proof), token,
                    status=>Diagnostic($"lease HTTP={(int)status} elapsedMs={(long)Stopwatch.GetElapsedTime(started).TotalMilliseconds}"));
                if (response is null) {Diagnostic("lease response unavailable");return null;}
                var lease=ParseLease(response.RootElement, Stopwatch.GetElapsedTime(started), DateTimeOffset.UtcNow);
                Diagnostic(lease is null?"lease parse refused":"lease accepted");
                return lease;
            }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
        finally { localLock.Release(); }
    }

    internal sealed record EndpointTestOffer(Guid Id,DateTimeOffset Expires,int NextStage);
    internal async Task<EndpointTestOffer?> PollEndpointTestAsync(CancellationToken token)
    {
        await localLock.WaitAsync(token);
        try
        {
            using var held=OpenLock();
            var state=Read();
            if(state.Counter==long.MaxValue||!TryOrigin(state.Origin,out var origin))return null;
            var next=state with {Counter=state.Counter+1};
            using var key=ECDsa.Create();
            var raw=Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw,out var read);
                if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return null;
                var proof=Sign(key,$"Ma.VPN.Device.EndpointTestPoll.v1\n{state.DeviceId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n");
                Save(next);
                using var response=await Send(origin!,"endpoint-test/poll",new SignedStatus(state.DeviceId,next.Counter,proof),token);
                return response is null?null:ParseEndpointTestOffer(response.RootElement,DateTimeOffset.UtcNow);
            }
            finally{CryptographicOperations.ZeroMemory(raw);}
        }
        finally{localLock.Release();}
    }

    internal sealed record EndpointProbePermit(Guid TestId,Guid LeaseId,DateTimeOffset Expires,int NextStage);
    private sealed record SignedProbePermit(Guid DeviceId,Guid TestId,Guid LeaseId,long Counter,string Proof);
    internal async Task<EndpointProbePermit?> RequestEndpointProbeAsync(EndpointTestOffer offer,Guid leaseId,CancellationToken token)
    {
        if(offer.Id==Guid.Empty||leaseId==Guid.Empty||offer.NextStage is <4 or >7||offer.Expires<=DateTimeOffset.UtcNow)return null;
        await localLock.WaitAsync(token);
        try
        {
            using var held=OpenLock();
            var state=Read();
            if(state.Counter==long.MaxValue||!TryOrigin(state.Origin,out var origin)||offer.Expires<=DateTimeOffset.UtcNow)return null;
            var next=state with {Counter=state.Counter+1};
            using var key=ECDsa.Create();
            var raw=Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw,out var read);
                if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return null;
                var proof=Sign(key,$"Ma.VPN.Device.EndpointTestPermit.v1\n{state.DeviceId:D}\n{offer.Id:D}\n{leaseId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n");
                Save(next);
                using var response=await Send(origin!,"endpoint-test/permit",new SignedProbePermit(state.DeviceId,offer.Id,leaseId,next.Counter,proof),token);
                return response is null?null:ParseEndpointProbePermit(response.RootElement,offer,leaseId,DateTimeOffset.UtcNow);
            }
            finally{CryptographicOperations.ZeroMemory(raw);}
        }
        finally{localLock.Release();}
    }
    internal static EndpointProbePermit? ParseEndpointProbePermit(JsonElement root,EndpointTestOffer offer,Guid lease,DateTimeOffset now)
    {
        if(root.ValueKind!=JsonValueKind.Object||root.EnumerateObject().Count()!=1||!root.TryGetProperty("permit",out var permit)||
            permit.ValueKind!=JsonValueKind.Object)return null;
        var fields=permit.EnumerateObject().ToArray();
        if(fields.Length!=5||fields.Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count()!=5||
            !permit.TryGetProperty("testId",out var id)||id.ValueKind!=JsonValueKind.String||!id.TryGetGuid(out var test)||test!=offer.Id||test==Guid.Empty||
            !permit.TryGetProperty("leaseId",out var node)||node.ValueKind!=JsonValueKind.String||!node.TryGetGuid(out var exact)||exact!=lease||lease==Guid.Empty||
            !permit.TryGetProperty("expires",out var expiration)||expiration.ValueKind!=JsonValueKind.String||!expiration.TryGetDateTimeOffset(out var expiry)||
            expiry<=now||expiry>offer.Expires||expiry>now.AddSeconds(25)||
            !permit.TryGetProperty("nextStage",out var stage)||stage.ValueKind!=JsonValueKind.Number||!stage.TryGetInt32(out var nextStage)||nextStage!=offer.NextStage||nextStage is <4 or >7||
            !permit.TryGetProperty("activation",out var active)||active.ValueKind!=JsonValueKind.False)return null;
        return new(test,lease,expiry,nextStage);
    }
    private sealed record SignedEndpointEvidence(Guid DeviceId,Guid TestId,long Counter,Guid EventId,int Stage,bool Passed,string Proof,Guid LeaseId);
    // Only the test-specific caller may supply actual observed outcomes.
    // Discovery itself is read-only and never invokes this method.
    internal async Task<bool> ReportEndpointTestAsync(EndpointProbePermit permit,Guid eventId,int stage,bool passed,CancellationToken token)
    {
        if(permit.TestId==Guid.Empty||permit.LeaseId==Guid.Empty||eventId==Guid.Empty||stage is <4 or >7||stage!=permit.NextStage||permit.Expires<=DateTimeOffset.UtcNow)return false;
        await localLock.WaitAsync(token);
        try
        {
            using var held=OpenLock();
            var state=Read();
            if(state.Counter==long.MaxValue||!TryOrigin(state.Origin,out var origin)||permit.Expires<=DateTimeOffset.UtcNow)return false;
            var next=state with {Counter=state.Counter+1};
            using var key=ECDsa.Create();
            var raw=Convert.FromBase64String(Padded(state.PrivateKey));
            try
            {
                key.ImportPkcs8PrivateKey(raw,out var read);
                if(read!=raw.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")return false;
                var proof=Sign(key,$"Ma.VPN.Device.EndpointTest.v2\n{state.DeviceId:D}\n{permit.TestId:D}\n{permit.LeaseId:D}\n{next.Counter.ToString(CultureInfo.InvariantCulture)}\n{eventId:D}\n{stage.ToString(CultureInfo.InvariantCulture)}\n{(passed?"pass":"fail")}\n");
                Save(next);
                using var response=await Send(origin!,"endpoint-test/evidence",new SignedEndpointEvidence(state.DeviceId,permit.TestId,next.Counter,eventId,stage,passed,proof,permit.LeaseId),token);
                return response is not null&&response.RootElement.ValueKind==JsonValueKind.Object&&response.RootElement.EnumerateObject().Count()==1&&
                    response.RootElement.TryGetProperty("recorded",out var recorded)&&recorded.ValueKind==JsonValueKind.True;
            }
            finally{CryptographicOperations.ZeroMemory(raw);}
        }
        finally{localLock.Release();}
    }

    // Reject every unexpected field (including a server address or credential)
    // and never interpret discovery as permission to activate a tunnel.
    internal static EndpointTestOffer? ParseEndpointTestOffer(JsonElement root,DateTimeOffset now)
    {
        if(root.ValueKind!=JsonValueKind.Object||root.EnumerateObject().Count()!=1||
          !root.TryGetProperty("test",out var offer)||offer.ValueKind!=JsonValueKind.Object)return null;
        var fields=offer.EnumerateObject().ToArray();
        if(fields.Length!=4||fields.Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count()!=4||
          !offer.TryGetProperty("id",out var id)||id.ValueKind!=JsonValueKind.String||!id.TryGetGuid(out var test)||test==Guid.Empty||
          !offer.TryGetProperty("expires",out var expires)||expires.ValueKind!=JsonValueKind.String||!expires.TryGetDateTimeOffset(out var expiry)||
          expiry<=now||expiry>now.AddSeconds(300)||
          !offer.TryGetProperty("nextStage",out var stage)||stage.ValueKind!=JsonValueKind.Number||!stage.TryGetInt32(out var nextStage)||nextStage is <0 or >9||
          !offer.TryGetProperty("activation",out var activation)||activation.ValueKind!=JsonValueKind.False)return null;
        return new(test,expiry,nextStage);
    }

    internal static ManagedLease? ParseLease(JsonElement root, TimeSpan elapsed, DateTimeOffset now)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        var fields = root.EnumerateObject().ToArray();
        if (fields.Length != 5 || fields.Select(x => x.Name).Distinct(StringComparer.Ordinal).Count() != 5 ||
            !root.TryGetProperty("leaseId", out var id) || id.ValueKind != JsonValueKind.String || !id.TryGetGuid(out var leaseId) || leaseId == Guid.Empty ||
            !root.TryGetProperty("profile", out var profileNode) || profileNode.ValueKind != JsonValueKind.String ||
            profileNode.GetString() is not { Length: > 0 and <= 4096 } profile ||
            !root.TryGetProperty("region", out var regionNode) || regionNode.ValueKind != JsonValueKind.String ||
            regionNode.GetString() is not { Length: 2 } region || !region.All(c => c is >= 'A' and <= 'Z') ||
            !root.TryGetProperty("expiresAt", out var expiryNode) || expiryNode.ValueKind != JsonValueKind.String ||
            !expiryNode.TryGetDateTimeOffset(out var expiry) || !root.TryGetProperty("leaseSeconds", out var secondsNode) ||
            secondsNode.ValueKind != JsonValueKind.Number || !secondsNode.TryGetInt32(out var seconds) || seconds is < 3 or > 60)
            return null;
        if (PanelLink.Prepare(profile, out var canonical) != null || canonical != profile || profile.Contains('#') ||
            !profile.Contains("&support-x25519mlkem768=true", StringComparison.Ordinal) ||
            !profile.Contains("&fp=chrome", StringComparison.Ordinal)) return null;
        // Subtract full round trip and a safety margin. Never extend a lease after local clock drift.
        var valid = TimeSpan.FromSeconds(Math.Min(seconds - elapsed.TotalSeconds - 1, (expiry - now).TotalSeconds - 1));
        return valid >= TimeSpan.FromSeconds(2) ? new ManagedLease(profile, region, valid, leaseId) : null;
    }

    // A local forget is never represented as server revocation.
    internal async Task ForgetAsync(CancellationToken token)
    {
        await localLock.WaitAsync(token);
        try
        {
            using var held = OpenLock();
            if (HasIdentity) { CheckFile(StatePath); File.Delete(StatePath); }
            AssignedRegion = null;
            ReadyToConnect = false;
        }
        finally { localLock.Release(); }
    }

    private static bool TryOrigin(string? value, out Uri? origin)
    {
        origin = null;
        return value is { Length: > 0 and <= 512 } && Uri.TryCreate(value, UriKind.Absolute, out origin) &&
            origin.Scheme == Uri.UriSchemeHttps && origin.UserInfo.Length == 0 && origin.AbsolutePath == "/" &&
            origin.Query.Length == 0 && origin.Fragment.Length == 0 && !string.IsNullOrEmpty(origin.Host);
    }

    private async Task<JsonDocument?> Send(Uri origin, string operation, object payload, CancellationToken token, Action<HttpStatusCode>? status = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/api/device/" + operation))
        { Content = JsonContent.Create(payload) };
        using var result = await transport.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        status?.Invoke(result.StatusCode);
        int limit = operation == "customer/subscription" ? 40960 : 4096;
        if (result.StatusCode != HttpStatusCode.OK || result.Content.Headers.ContentLength > limit ||
            result.Content.Headers.ContentType?.MediaType != "application/json") return null;
        using var stream = await result.Content.ReadAsStreamAsync(deadline.Token);
        byte[] bytes = new byte[limit + 1];
        var n = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, deadline.Token);
        if (n > limit) return null;
        try { return JsonDocument.Parse(bytes.AsMemory(0,n), new JsonDocumentOptions { MaxDepth = 4 }); }
        catch (JsonException) { return null; }
    }

    private static bool ReadIdentityOnly(JsonElement root, bool enrollment, out Guid id, out string? region, out bool ready)
    {
        id = Guid.Empty;
        region = null;
        ready = false;
        if (root.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(StringComparer.Ordinal);
        string? connection = null;
        foreach (var property in root.EnumerateObject())
        {
            if (!names.Add(property.Name) || property.Value.ValueKind != JsonValueKind.String) return false;
            if (property.Name == "state" && property.Value.GetString() == "enrolled") continue;
            if (property.Name == "connection" && property.Value.GetString() is "unavailable" or "pending" or "ready")
            { connection = property.Value.GetString(); continue; }
            if (enrollment && property.Name == "deviceId" && property.Value.TryGetGuid(out id) && id != Guid.Empty) continue;
            if (!enrollment && property.Name == "region" && property.Value.GetString() is { Length: 2 } candidate &&
                candidate.All(c => c is >= 'A' and <= 'Z')) { region = candidate; continue; }
            return false;
        }
        if (!names.Contains("state") || connection is null) return false;
        if (enrollment) return names.Count == 3 && id != Guid.Empty && connection == "unavailable";
        ready = connection == "ready";
        return connection is "pending" or "ready" ? names.Count == 3 && region is not null :
            names.Count == 2 && region is null;
    }

    private FileStream OpenLock()
    {
        if (!Path.IsPathFullyQualified(directory)) throw new IOException("Private identity unavailable.");
        if (OperatingSystem.IsWindows()) return WindowsManagedIdentity.OpenLock(directory);
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())) throw new IOException("Private identity unavailable.");
        Directory.CreateDirectory(directory, PrivateDirectory);
        var info = new DirectoryInfo(directory);
        if (info.LinkTarget is not null || File.GetUnixFileMode(directory) != PrivateDirectory)
            throw new IOException("Private identity unavailable.");
        var lockPath = Path.Combine(directory, "identity.lock");
        if (File.Exists(lockPath) || new FileInfo(lockPath).LinkTarget is not null) CheckFile(lockPath);
        return new FileStream(lockPath, new FileStreamOptions
        { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None, UnixCreateMode = PrivateFile });
    }

    private static void CheckFile(string path)
    {
        if (OperatingSystem.IsWindows()) { WindowsManagedIdentity.CheckPrivate(new FileInfo(path)); return; }
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid()) || new FileInfo(path).LinkTarget is not null ||
            File.GetUnixFileMode(path) != PrivateFile) throw new IOException("Private identity unavailable.");
    }

    private State Read()
    {
        CheckFile(StatePath);
        using var stream = new FileStream(StatePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 1 or > 8192) throw new IOException("Private identity unavailable.");
        State state;
        if (OperatingSystem.IsWindows())
        {
            var encrypted = new byte[(int)stream.Length]; stream.ReadExactly(encrypted);
            var plain = WindowsManagedIdentity.Transform(encrypted, false);
            try { state = JsonSerializer.Deserialize<State>(plain) ?? throw new IOException("Private identity unavailable."); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        else { if (stream.Length > 4096) throw new IOException("Private identity unavailable."); state = JsonSerializer.Deserialize<State>(stream) ?? throw new IOException("Private identity unavailable."); }
        if (state.DeviceId == Guid.Empty || state.Counter < 0 || state.PrivateKey is not { Length: > 0 and <= 1024 })
            throw new IOException("Private identity unavailable.");
        return state;
    }

    private void Save(State state)
    {
        if (OperatingSystem.IsWindows())
        {
            var plain=JsonSerializer.SerializeToUtf8Bytes(state);
            try { WindowsManagedIdentity.Save(directory, StatePath, plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
            return;
        }
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())) throw new IOException("Private identity unavailable.");
        if (HasIdentity || new FileInfo(StatePath).LinkTarget is not null) CheckFile(StatePath);
        var tmp = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(tmp, new FileStreamOptions
            { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, UnixCreateMode = PrivateFile }))
            {
                JsonSerializer.Serialize(stream, state);
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmp, StatePath, overwrite: true);
        }
        finally { File.Delete(tmp); }
    }

    private static string Sign(ECDsa key, string value) => Encode(key.SignData(Encoding.ASCII.GetBytes(value),
        HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    private static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static string Padded(string value) => value.Replace('-','+').Replace('_','/') + new string('=', (4-value.Length%4)%4);
    private static bool Decode(string value, int size, out byte[] bytes)
    {
        bytes = [];
        try { bytes = Convert.FromBase64String(Padded(value)); return bytes.Length == size && Encode(bytes) == value; }
        catch (FormatException) { return false; }
    }
}


// Per-user private DACL plus Windows DPAPI CurrentUser scope. We do not trust an
// inherited directory, reparse point or a state file readable by another user.
// Administrators and hostile same-user code are outside the installation boundary.
[SupportedOSPlatform("windows")]
internal static class WindowsManagedIdentity
{
    private static SecurityIdentifier User { get { using var identity=WindowsIdentity.GetCurrent();return identity.User??throw new IOException("Identity unavailable."); } }
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static void CheckReparse(FileSystemInfo info)
    {
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null)
            throw new IOException("Private identity unavailable.");
    }
    internal static void CheckPrivate(FileSystemInfo info)
    {
        CheckReparse(info);
        var security = info switch
        {
            DirectoryInfo directory => (FileSystemSecurity)directory.GetAccessControl(),
            FileInfo file => file.GetAccessControl(),
            _ => throw new IOException("Private identity unavailable.")
        };
        var user = User;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true,typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && !rule.IdentityReference.Equals(user) && !rule.IdentityReference.Equals(SystemSid))
                throw new IOException("Private identity unavailable.");
    }
    private static void EnsureDirectory(string path)
    {
        var info=new DirectoryInfo(path);
        if(!info.Exists)
        {
            if(info.LinkTarget is not null) throw new IOException("Private identity unavailable.");
            var parent=info.Parent??throw new IOException("Private identity unavailable.");
            CheckReparse(parent);
            var sid=User;
            var security=new DirectorySecurity();
            security.SetAccessRuleProtection(true,false);
            security.SetOwner(sid);
            security.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(SystemSid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            info.Create(security);
        }
        CheckPrivate(new DirectoryInfo(path));
    }
    internal static FileStream OpenLock(string directory)
    {
        EnsureDirectory(directory);
        var path=Path.Combine(directory,"identity.lock");
        var info=new FileInfo(path);
        if(info.Exists || info.LinkTarget is not null) CheckPrivate(info);
        var stream=new FileStream(path,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        try { CheckPrivate(new FileInfo(path)); return stream; }
        catch { stream.Dispose(); throw; }
    }
    internal static void Save(string directory,string path,byte[] plain)
    {
        EnsureDirectory(directory);
        var info=new FileInfo(path);
        if(info.Exists||info.LinkTarget is not null) CheckPrivate(info);
        var encrypted=Transform(plain,true);
        var temp=Path.Combine(directory,Guid.NewGuid().ToString("N")+".tmp");
        try
        {
            using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            { f.Write(encrypted);f.Flush(flushToDisk:true); }
            CheckPrivate(new FileInfo(temp));
            File.Move(temp,path,overwrite:true);
            CheckPrivate(new FileInfo(path));
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); File.Delete(temp); }
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Size; public IntPtr Data; }
    [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob data,string? description,IntPtr entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob result);
    [DllImport("crypt32.dll",SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob data,IntPtr description,IntPtr entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob result);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr data);
    internal static byte[] Transform(byte[] input,bool protect)
    {
        if(input.Length is <1 or >8192)throw new IOException("Private identity unavailable.");
        var pinned=GCHandle.Alloc(input,GCHandleType.Pinned);
        var source=new Blob{Size=input.Length,Data=pinned.AddrOfPinnedObject()};
        Blob result=default;
        try
        {
            const uint noUi=1; // CRYPTPROTECT_UI_FORBIDDEN, never LOCAL_MACHINE.
            bool ok=protect?CryptProtectData(ref source,null,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,noUi,out result):
                CryptUnprotectData(ref source,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,noUi,out result);
            if(!ok||result.Size is <1 or >8192||result.Data==IntPtr.Zero)throw new IOException("Private identity unavailable.");
            var bytes=new byte[result.Size];Marshal.Copy(result.Data,bytes,0,bytes.Length);return bytes;
        }
        finally
        {
            if(result.Data!=IntPtr.Zero){if(result.Size is >0 and <=8192)for(int i=0;i<result.Size;i++)Marshal.WriteByte(result.Data,i,0);LocalFree(result.Data);}
            pinned.Free();
        }
    }
}
