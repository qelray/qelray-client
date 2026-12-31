using System.Diagnostics;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ma.Vpn.Desktop;

// Uses the same verified selected-app-only engine, but with a different,
// private RAM-backed HOME. Never touches the imported profile or host routes.
internal sealed class ManagedTunnelRunner
{
    private const UnixFileMode PrivateDir = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private readonly SemaphoreSlim serial = new(1,1);
    private readonly WindowsManagedTunnelRunner? windows=OperatingSystem.IsWindows()?new():null;
    private readonly string executable = Path.Combine(AppContext.BaseDirectory,"mavpn");
    private readonly string sessionHome=Path.Combine("/dev/shm","mavpn-managed-"+Guid.NewGuid().ToString("N"));
    private string? home;
    private byte[]? profileDigest;
    private Guid leaseId;
    private ManagedLease? currentLease;
    private long renewalSequence;
    private TaskCompletionSource<long>? renewalAck;
    private bool renewable;
    private Process? process;
    private CancellationTokenSource? expiry;
    public bool OwnsProcess => windows?.OwnsProcess ?? (process is not null || home is not null);
    public bool Running => windows?.Running ?? (process is { HasExited: false } && expiry is { IsCancellationRequested: false } &&
        currentLease is {} lease && lease.ValidFor>TimeSpan.Zero);
    public string? ProxySocket => windows is null && Running && home is not null ? Path.Combine(home,".mavpn","proxy.sock") : null;
    // Explicit selected-application usage. Curl supports SOCKS5 over a
    // Unix socket; the generated path contains only fixed text and a GUID.
    // Disable curlrc/NO_PROXY so the sample cannot silently bypass the proxy.
    public string? ProxyCommand => windows is not null?windows.ProxyCommand:
        ProxySocket is {} path ? $"curl --disable --noproxy \"\" --proxy socks5h://localhost{path} https://example.com/" : null;
    internal LocalSocksAccess? WindowsLocalAccess => windows?.LocalAccess;
    internal TimeSpan WindowsLeaseRemaining=>windows?.LeaseRemaining??TimeSpan.Zero;
    public bool EngineVerified => new CliSession().Verified();
    internal Guid CurrentLeaseId=>windows?.CurrentLeaseId??(Running&&currentLease is {} active&&active.ValidFor>TimeSpan.Zero?leaseId:Guid.Empty);
    internal bool HasCurrentLease(Guid id)=>id!=Guid.Empty&&CurrentLeaseId==id;

    public Task<bool> StartAsync(ManagedLease lease,CancellationToken token,string? upstream=null) =>
        windows is not null ? (upstream is null ? windows.StartAsync(lease,token,false) : Task.FromResult(false)) : StartCoreAsync(lease,token,upstream,false);
    public Task<bool> StartRenewableAsync(ManagedLease lease,CancellationToken token,string? upstream=null) =>
        windows is not null ? (upstream is null ? windows.StartAsync(lease,token,true) : Task.FromResult(false)) : StartCoreAsync(lease,token,upstream,true);

    private async Task<bool> StartCoreAsync(ManagedLease lease,CancellationToken token,string? upstream,bool allowRenewal)
    {
        await serial.WaitAsync(token);
        try
        {
            if (process is not null || !EngineVerified || !OperatingSystem.IsLinux() || !RamBacked())
                return false;
            if (upstream is not null && !UpstreamProxy.TryParse(upstream,out _)) return false;
            if (lease.ValidFor < TimeSpan.FromSeconds(2) || lease.ValidFor > TimeSpan.FromSeconds(60)) return false;
            var path=sessionHome;
            if(Directory.Exists(path)||new DirectoryInfo(path).LinkTarget is not null)return false;
            Directory.CreateDirectory(path,PrivateDir);
            if (new DirectoryInfo(path).LinkTarget is not null || File.GetUnixFileMode(path)!=PrivateDir) return false;
            home=path;
            var remaining = lease.ValidFor;
            if (remaining < TimeSpan.FromSeconds(2)) { Directory.Delete(path); home=null; return false; }
            expiry=new CancellationTokenSource(remaining);
            var lifetime=expiry;
            using var start=CancellationTokenSource.CreateLinkedTokenSource(token,lifetime.Token);
            try
            {
                // The engine owns a second deadline and an EOF guard. No managed
                // profile reaches the persistent import path, even during a crash.
                var milliseconds = (int)Math.Floor(lease.ValidFor.TotalMilliseconds);
                if(milliseconds<1000 || milliseconds>60000) throw new IOException("Lease too short.");
                renewable=allowRenewal;
                if(allowRenewal && lease.LeaseId==Guid.Empty) throw new IOException("Renewable lease identity required.");
                process=Spawn(allowRenewal ? "connect-managed-renewable" : "connect-managed",
                    milliseconds.ToString(CultureInfo.InvariantCulture),allowRenewal?lease.DeadlineMilliseconds.ToString(CultureInfo.InvariantCulture):null,upstream);
                profileDigest=Digest(lease.Profile);
                leaseId=lease.LeaseId;
                currentLease=lease;
                renewalSequence=0;
                await process.StandardInput.WriteLineAsync(lease.Profile.AsMemory(),start.Token);
                await process.StandardInput.FlushAsync(start.Token);
                // Keep this pipe open. Closing the parent revokes the engine.
                var proxy=Path.Combine(path,".mavpn","proxy.sock");
                var control=Path.Combine(path,".mavpn","control.sock");
                while(!process.HasExited &&
                      !(File.Exists(proxy)&&File.Exists(control)))
                    await Task.Delay(60,start.Token);
                if(process.HasExited)throw new IOException("Managed connection refused.");
                // The Go engine has passed its tunnel DNS probe before opening sockets.
                start.Token.ThrowIfCancellationRequested();
                _=ExpireAsync(lifetime);
                return true;
            }
            catch(Exception)
            {
                await StopCoreAsync();
                return false;
            }
        }
        finally { serial.Release(); }
    }

    private static byte[] Digest(string value)
    {
        var bytes=Encoding.UTF8.GetBytes(value);
        try{return SHA256.HashData(bytes);}
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }

    // Only a new server-issued lease for the same exact profile can extend
    // the existing engine. New endpoint/profile requires a clean reconnect.
    public async Task<bool> RenewAsync(ManagedLease lease,CancellationToken token)
    {
        if(windows is not null)return await windows.RenewAsync(lease,token);
        await serial.WaitAsync(token);
        try
        {
            if(!renewable||!Running||process is null||expiry is null||profileDigest is null||
               lease.LeaseId==Guid.Empty||lease.LeaseId==leaseId||renewalSequence==long.MaxValue)return false;
            var digest=Digest(lease.Profile);
            try{if(!CryptographicOperations.FixedTimeEquals(digest,profileDigest))return false;}
            finally{CryptographicOperations.ZeroMemory(digest);}
            var remaining=lease.ValidFor;
            if(remaining<TimeSpan.FromSeconds(2)||remaining>TimeSpan.FromSeconds(60))return false;
            var seq=++renewalSequence;
            var ack=new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref renewalAck,ack);
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token,expiry.Token);
            limit.CancelAfter(TimeSpan.FromSeconds(1));
            try
            {
                var frame=FormattableString.Invariant($"renew {seq} {(int)Math.Floor(remaining.TotalMilliseconds)} {lease.DeadlineMilliseconds}");
                await process.StandardInput.WriteLineAsync(frame.AsMemory(),limit.Token);
                await process.StandardInput.FlushAsync(limit.Token);
                if(await ack.Task.WaitAsync(limit.Token)!=seq||!Running)
                    throw new IOException("Renewal not confirmed.");
                remaining=lease.ValidFor;
                if(remaining<=TimeSpan.Zero)throw new IOException("Renewal expired.");
                expiry.CancelAfter(remaining);
                leaseId=lease.LeaseId;
                currentLease=lease;
                return true;
            }
            catch(Exception)
            {
                await StopCoreAsync();
                return false;
            }
            finally{Volatile.Write(ref renewalAck,null);}
        }
        finally{serial.Release();}
    }

    internal Task<EndpointObservation?> ObserveEndpointAsync(ManagedDeviceSession.EndpointProbePermit permit,CancellationToken token)
        =>windows is not null?windows.ObserveEndpointAsync(permit,token):ObserveCoreAsync(permit,token);

    // Non-reporting local data-path health uses the existing managed-only
    // fixed-target IPC. It neither requests a permit nor produces evidence.
    internal Task<EndpointObservation?> ObserveHealthAsync(CancellationToken token)
        => windows is not null?windows.ObserveHealthAsync(token):ObserveCoreAsync(null,token);

    private async Task<EndpointObservation?> ObserveCoreAsync(ManagedDeviceSession.EndpointProbePermit? permit,CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            if(!Running||home is null||currentLease is not {} lease||expiry is not {} life)return null;
            var exact=leaseId;
            var ms=permit is null?EndpointObservation.HealthBudget(lease.ValidFor):EndpointObservation.Budget(permit,exact,lease.ValidFor,DateTimeOffset.UtcNow);
            if(ms==0)return null;
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token,life.Token);
            long started=Stopwatch.GetTimestamp();
            timeout.CancelAfter(TimeSpan.FromMilliseconds(ms+ManagedTransportHealth.IpcMarginMilliseconds));
            using var socket=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(Path.Combine(home,".mavpn","control.sock")),timeout.Token);
            using var stream=new NetworkStream(socket,false);
            var frame=new byte[5];frame[0]=(byte)'t';BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1),(uint)ms);
            await stream.WriteAsync(frame,timeout.Token);
            var response=new byte[4];await stream.ReadExactlyAsync(response,timeout.Token);
            if(!Running||leaseId!=exact||permit is not null&&permit.Expires<=DateTimeOffset.UtcNow||lease.ValidFor<=TimeSpan.Zero)return null;
            if(timeout.IsCancellationRequested||permit is null&&Stopwatch.GetElapsedTime(started)>=TimeSpan.FromMilliseconds(ms))return null;
            return EndpointObservation.ParseWire(response);
        }
        catch(Exception ex) when(ex is IOException or SocketException or OperationCanceledException){return null;}
        finally{serial.Release();}
    }

    private async Task ExpireAsync(CancellationTokenSource lifetime)
    {
        try { await Task.Delay(Timeout.InfiniteTimeSpan,lifetime.Token); }
        catch(OperationCanceledException){}
        await serial.WaitAsync();
        try { if(ReferenceEquals(expiry,lifetime))await StopCoreAsync(); }
        catch(IOException) { /* retain process ownership so UI can retry stop */ }
        finally { serial.Release(); }
    }

    public async Task StopAsync()
    {
        if(windows is not null){await windows.StopAsync();return;}
        await serial.WaitAsync();
        try { await StopCoreAsync(); }
        finally { serial.Release(); }
    }

    private async Task StopCoreAsync()
    {
        expiry?.Cancel();
        expiry?.Dispose();
        expiry=null;
        renewable=false;
        leaseId=Guid.Empty;
        currentLease=null;
        renewalSequence=0;
        if(profileDigest is not null){CryptographicOperations.ZeroMemory(profileDigest);profileDigest=null;}
        if(process is not null)
        {
            // Cooperative EOF first; hard kill is only a bounded fallback.
            try { process.StandardInput.Close(); } catch(IOException) { }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(1)); }
            catch(TimeoutException) { Kill(process); }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3)); }
            catch(TimeoutException) { throw new IOException("Managed process did not stop."); }
            process.Dispose();
            process=null;
        }
        if(home is not null)
        {
            // Only the unique private temporary HOME created by this instance.
            Directory.Delete(home,recursive:true);
            home=null;
        }
    }

    private Process Spawn(string command,string milliseconds,string? deadline,string? upstream=null)
    {
        var settings=new ProcessStartInfo(executable)
        {UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        settings.ArgumentList.Add(command);
        settings.ArgumentList.Add(milliseconds);
        if(deadline is not null) settings.ArgumentList.Add(deadline);
        if(upstream is not null)settings.ArgumentList.Add(upstream);
        settings.Environment["HOME"]=home;
        var child=Process.Start(settings)??throw new IOException("Managed engine unavailable.");
        child.OutputDataReceived+=(_,e)=>
        {
            const string prefix="LEASE-RENEWED ";
            if(e.Data is { } line && line.StartsWith(prefix,StringComparison.Ordinal) &&
                long.TryParse(line.AsSpan(prefix.Length),NumberStyles.None,CultureInfo.InvariantCulture,out var seq))
                Volatile.Read(ref renewalAck)?.TrySetResult(seq);
        };
        child.BeginOutputReadLine();
        child.BeginErrorReadLine();
        return child;
    }

    private static void Kill(Process child)
    {
        if(!child.HasExited)
        {
            try { child.Kill(entireProcessTree:true); }
            catch(InvalidOperationException) { }
        }
    }

    private static bool RamBacked()
    {
        if(new DirectoryInfo("/dev/shm").LinkTarget is not null)return false;
        foreach(var line in File.ReadLines("/proc/self/mountinfo"))
        {
            var split=line.Split(" - ",2);
            if(split.Length!=2)continue;
            var fields=split[0].Split(' ');
            if(fields.Length>5&&fields[4]=="/dev/shm"&&split[1].StartsWith("tmpfs ",StringComparison.Ordinal))
                return true;
        }
        return false;
    }
}
