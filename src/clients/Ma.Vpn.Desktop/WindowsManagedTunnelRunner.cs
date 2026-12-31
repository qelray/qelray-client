using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;

namespace Ma.Vpn.Desktop;

// Foreground, selected-app-only Windows managed child. Lease credentials travel
// only through its private stdin. Engine owns an independent deadline/EOF guard.
internal sealed class WindowsManagedTunnelRunner
{
    private readonly SemaphoreSlim serial=new(1,1);
    private readonly object gate=new();
    private Process? child;
    private ManagedLease? current;
    private byte[]? digest;
    private long sequence,observationSequence;
    private TaskCompletionSource<EndpointObservation?>? observation;
    private bool connected,renewable;
    private int port;
    private string? password;
    private TaskCompletionSource<bool>? started,health;
    private TaskCompletionSource<long>? renewed;
    public bool OwnsProcess {get{lock(gate)return child is not null;}}
    public bool Running {get{lock(gate)return IsRunning();}}
    internal TimeSpan LeaseRemaining {get{lock(gate)return IsRunning()?current!.ValidFor:TimeSpan.Zero;}}
    internal Guid CurrentLeaseId {get{lock(gate)return IsRunning()?current!.LeaseId:Guid.Empty;}}
    private bool IsRunning()=>connected&&child is {HasExited:false}&&current is {} lease&&lease.ValidFor>TimeSpan.Zero;
    internal LocalSocksAccess? LocalAccess
    {
        get{lock(gate)return IsRunning()&&password is {} secret?new(port,secret):null;}
    }
    public string? ProxyCommand
    {
        get{lock(gate)return IsRunning()&&password!=null
            ? $"curl.exe --noproxy \"\" --proxy socks5h://127.0.0.1:{port} --proxy-user \"mavpn:{password}\" https://example.com/"
            :null;}
    }
    private static byte[] Hash(string value)
    {
        var data=Encoding.UTF8.GetBytes(value);
        try{return SHA256.HashData(data);}finally{CryptographicOperations.ZeroMemory(data);}
    }
    public async Task<bool> StartAsync(ManagedLease lease,CancellationToken token,bool renew)
    {
        await serial.WaitAsync(token);
        try
        {
            if(!OperatingSystem.IsWindows()||!new SelectedAppSession().Verified()||lease.LeaseId==Guid.Empty||
               lease.ValidFor<TimeSpan.FromSeconds(2)||lease.ValidFor>TimeSpan.FromSeconds(60)){ManagedDeviceSession.Diagnostic("engine preflight refused");return false;}
            Process p;
            TaskCompletionSource<bool> ready=new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock(gate)
            {
                if(child!=null){ManagedDeviceSession.Diagnostic("engine already owned");return false;}
                var ms=(int)Math.Floor(lease.ValidFor.TotalMilliseconds);
                if(ms<1000||ms>60000)return false;
                var info=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"mavpn.exe"))
                {UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                info.ArgumentList.Add("serve-managed");
                info.ArgumentList.Add(ms.ToString(CultureInfo.InvariantCulture));
                info.ArgumentList.Add(lease.DeadlineMilliseconds.ToString(CultureInfo.InvariantCulture));
                p=new Process{StartInfo=info,EnableRaisingEvents=true};
                p.OutputDataReceived+=(_,e)=>{if(e.Data!=null)Apply(p,e.Data);};
                p.ErrorDataReceived+=(_,_)=>{};
                p.Exited+=(_,_)=>{lock(gate){if(ReferenceEquals(child,p))Reset();}};
                try{if(!p.Start()){p.Dispose();return false;}}catch{p.Dispose();throw;}
                child=p;current=lease;digest=Hash(lease.Profile);sequence=0;renewable=renew;started=ready;
                p.BeginOutputReadLine();p.BeginErrorReadLine();
            }
            try
            {
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(lease.ValidFor);
                await p.StandardInput.WriteLineAsync(lease.Profile.AsMemory(),timeout.Token);
                await p.StandardInput.FlushAsync(timeout.Token);
                if(await ready.Task.WaitAsync(timeout.Token)&&Running)return true;
                ManagedDeviceSession.Diagnostic("engine start not confirmed");
            }
            catch(Exception){ManagedDeviceSession.Diagnostic("engine start unavailable");}
            await StopCoreAsync();return false;
        }
        catch(Exception){ManagedDeviceSession.Diagnostic("engine launch refused");try{await StopCoreAsync();}catch(IOException){}return false;}
        finally{serial.Release();}
    }
    public async Task<bool> RenewAsync(ManagedLease lease,CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            Process p;long seq;TaskCompletionSource<long> ack=new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock(gate)
            {
                if(!renewable||!IsRunning()||child is not {} owned||current is not {} old||digest is null||
                   lease.LeaseId==Guid.Empty||lease.LeaseId==old.LeaseId||sequence==long.MaxValue)return false;
                var h=Hash(lease.Profile);
                try{if(!CryptographicOperations.FixedTimeEquals(h,digest))return false;}
                finally{CryptographicOperations.ZeroMemory(h);}
                if(lease.ValidFor<TimeSpan.FromSeconds(2)||lease.ValidFor>TimeSpan.FromSeconds(60))return false;
                p=owned;seq=++sequence;renewed=ack;
            }
            try
            {
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(1));
                var frame=lease.RenewalFrame(seq);
                await p.StandardInput.WriteLineAsync(frame.AsMemory(),timeout.Token);
                await p.StandardInput.FlushAsync(timeout.Token);
                if(await ack.Task.WaitAsync(timeout.Token)!=seq)throw new IOException();
                lock(gate)
                {
                    if(!IsRunning()||lease.ValidFor<=TimeSpan.Zero)throw new IOException();
                    current=lease;renewed=null;
                }
                return true;
            }
            catch(Exception){await StopCoreAsync();return false;}
        }
        finally{serial.Release();}
    }
    internal Task<EndpointObservation?> ObserveEndpointAsync(ManagedDeviceSession.EndpointProbePermit permit,CancellationToken token)=>ObserveCoreAsync(permit,token);
    internal Task<EndpointObservation?> ObserveHealthAsync(CancellationToken token)=>ObserveCoreAsync(null,token);
    private async Task<EndpointObservation?> ObserveCoreAsync(ManagedDeviceSession.EndpointProbePermit? permit,CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            Process p;long seq;int ms;Guid exact;
            TaskCompletionSource<EndpointObservation?> ack=new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock(gate)
            {
                if(!IsRunning()||child is not {} owned||current is not {} lease||observation is not null||observationSequence==long.MaxValue)return null;
                exact=lease.LeaseId;
                ms=permit is null?EndpointObservation.HealthBudget(lease.ValidFor):EndpointObservation.Budget(permit,exact,lease.ValidFor,DateTimeOffset.UtcNow);
                if(ms==0)return null;
                p=owned;seq=++observationSequence;observation=ack;
            }
            try
            {
                long started=Stopwatch.GetTimestamp();
                TimeSpan responseBudget=TimeSpan.FromMilliseconds(ms+ManagedTransportHealth.IpcMarginMilliseconds);
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(responseBudget);
                await p.StandardInput.WriteLineAsync(FormattableString.Invariant($"test {seq} {ms}").AsMemory(),timeout.Token);
                await p.StandardInput.FlushAsync(timeout.Token);
                var result=await ack.Task.WaitAsync(timeout.Token);
                if(timeout.IsCancellationRequested||Stopwatch.GetElapsedTime(started)>=responseBudget)return null;
                lock(gate)return IsRunning()&&current?.LeaseId==exact&&(permit is null||permit.Expires>DateTimeOffset.UtcNow)?result:null;
            }
            catch(Exception ex) when(ex is IOException or OperationCanceledException){return null;}
            // Retain a timed-out sequence until the late frame drains or the
            // child exits; a later request cannot consume that old result.
        }
        finally{serial.Release();}
    }

    public async Task<bool> CheckAsync(CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            Process p;TaskCompletionSource<bool> ack=new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock(gate){if(!IsRunning()||child is not {} owned||health!=null)return false;p=owned;health=ack;}
            try
            {
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(20));
                await p.StandardInput.WriteLineAsync("status".AsMemory(),timeout.Token);
                await p.StandardInput.FlushAsync(timeout.Token);
                return await ack.Task.WaitAsync(timeout.Token)&&Running;
            }
            catch(Exception){return false;} // no new status is accepted until the late result drains or the child stops
        }
        finally{serial.Release();}
    }
    private void Apply(Process p,string line)
    {
        lock(gate)
        {
            if(!ReferenceEquals(child,p))return;
            try
            {
                if(line.Length>1500)throw new IOException();
                using var j=JsonDocument.Parse(line);var v=j.RootElement;
                switch(v.GetProperty("state").GetString())
                {
                    case "verifying": ManagedDeviceSession.Diagnostic("engine verifying");break;
                    case "connected":
                        if(connected || current is not {} lease || lease.ValidFor <= TimeSpan.Zero) throw new IOException();
                        ProxyAccess access = ProxyAccess.Parse(v, managed: true);
                        port=access.Port;password=access.Password;connected=true;ManagedDeviceSession.Diagnostic("engine startup verified");started?.TrySetResult(true);started=null;break;
                    case "renewed":
                        if(renewed is null||v.GetProperty("sequence").GetInt64()!=sequence)throw new IOException();
                        ManagedDeviceSession.Diagnostic("engine renewal acknowledged");renewed.TrySetResult(sequence);break;
                    case "health":
                        if(health is null)throw new IOException();
                        health.TrySetResult(IsRunning()&&v.GetProperty("ok").GetBoolean());health=null;break;
                    case "endpoint-observation":
                        if(observation is null||EndpointObservation.ParseFrame(v,observationSequence) is not {} observed)throw new IOException();
                        observation.TrySetResult(IsRunning()?observed:null);observation=null;break;
                    case "failed":
                        ManagedDeviceSession.Diagnostic("engine failed "+FailureCategory(v));
                        Reset();break;
                    case "disconnected":ManagedDeviceSession.Diagnostic("engine disconnected");Reset();break;
                    default:throw new IOException();
                }
            }
            catch(Exception){ManagedDeviceSession.Diagnostic("engine invalid frame");Reset();try{if(!p.HasExited)p.Kill();}catch{}}
        }
    }
    // Never log arbitrary engine strings: only the exact fixed failure enum.
    internal static string FailureCategory(JsonElement frame)
    {
        if(!frame.TryGetProperty("reason",out var reason)||reason.ValueKind!=JsonValueKind.String)return "unknown";
        return reason.GetString() switch
        {
            "invalid-command"=>"invalid-command","lease-refused"=>"lease-refused",
            "profile-refused"=>"profile-refused","transport-refused"=>"transport-refused",
            "hybrid-dns-refused"=>"hybrid-dns-refused","loopback-unavailable"=>"loopback-unavailable",
            "random-refused"=>"random-refused","https-probe-refused"=>"https-probe-refused",
            _=>"unknown"
        };
    }
    private void Reset()
    {
        observation?.TrySetResult(null);observation=null;observationSequence=0;
        connected=false;port=0;password=null;current=null;renewable=false;sequence=0;
        if(digest is not null){CryptographicOperations.ZeroMemory(digest);digest=null;}
        started?.TrySetResult(false);started=null;health?.TrySetResult(false);health=null;renewed?.TrySetResult(0);renewed=null;
    }
    public async Task StopAsync(){await serial.WaitAsync();try{await StopCoreAsync();}finally{serial.Release();}}
    private async Task StopCoreAsync()
    {
        Process? p;lock(gate){p=child;Reset();}
        if(p is null)return;
        try
        {
            if(!p.HasExited)
            {
                try{p.StandardInput.Close();}catch(IOException){}
                try{await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));}
                catch(TimeoutException){if(!p.HasExited)p.Kill();await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));}
            }
        }
        finally{lock(gate){if(ReferenceEquals(child,p)&&p.HasExited){child=null;p.Dispose();}}}
    }
}
