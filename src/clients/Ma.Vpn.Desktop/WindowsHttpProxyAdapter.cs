using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ma.Vpn.Desktop;

// Nonprivileged helper process, never a service. The helper is hash-pinned
// and can reach only the existing authenticated local SOCKS listener.
// A "listening" frame is not proof of traffic. This controller is not yet
// connected to the OS-proxy UI or any native settings writes.
internal sealed class WindowsHttpProxyAdapter
{
    internal const string HelperName="mavpn-system-proxy.exe";
    internal const string ExpectedSha256="b77884c19f213e38c9ed3018d14dd556521b47fcf38f2f2d411bbb185dc007d9";
    private readonly SemaphoreSlim serial=new(1,1);
    private readonly string helper=Path.Combine(AppContext.BaseDirectory,HelperName);
    private Process? child;
    private int port;
    private string? password;
    private bool blocked,blockedConfirmed,paused;
    internal bool OwnsProcess => child is not null;

    internal bool Running
    {
        get=>!paused&&Bound;
    }
    private bool Bound
    {
        get{try{return !blocked&&child is {HasExited:false}&&port is >0&&password is not null;}catch(InvalidOperationException){return false;}}
    }
    internal bool Reserved(int expectedPort)=>Bound&&port==expectedPort&&paused;
    internal int Port=>Running?port:0;
    internal bool SkipBrowserPassword {get;private set;}
    internal string? LocalProxyPassword=>Running&&!SkipBrowserPassword?password:null;

    internal Task<bool> StartAsync(int socksPort,string socksPassword,CancellationToken token,bool skipBrowserPassword=false)
    {
        if(socksPort is <1 or >65535||!Token(socksPassword))return Task.FromResult(false);
        string envelope=JsonSerializer.Serialize(new{port=socksPort,password=socksPassword,skipBrowserPassword});
        return LaunchAsync(new(envelope,socksPassword,skipBrowserPassword,0),token);
    }

    internal Task<bool> ReserveAsync(int savedPort,CancellationToken token)
    {
        if(savedPort is <1024 or >65535)return Task.FromResult(false);
        string envelope=FormattableString.Invariant($"reserve {savedPort}");
        return LaunchAsync(new(envelope,string.Empty,false,savedPort),token);
    }

    private sealed record Startup(string Envelope,string Upstream,bool SkipPassword,int ReservedPort);

    private async Task<bool> LaunchAsync(Startup request,CancellationToken token)
    {
        if(!OperatingSystem.IsWindows()||RuntimeInformation.ProcessArchitecture!=Architecture.X64)return false;
        await serial.WaitAsync(token);
        try
        {
            if(child is not null)return false;
            blocked=false;blockedConfirmed=false;paused=false;
            var info=new FileInfo(helper);
            if(!info.Exists||info.LinkTarget is not null||(info.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            using var pinned=new FileStream(helper,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(Convert.ToHexStringLower(SHA256.HashData(pinned))!=ExpectedSha256)return false;
            var start=new ProcessStartInfo(helper){UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
                WorkingDirectory=AppContext.BaseDirectory};
            start.ArgumentList.Add("--serve");
            var p=new Process{StartInfo=start};
            try{if(!p.Start()){p.Dispose();return false;}}catch{p.Dispose();throw;}
            child=p;
            // Do not preserve arbitrary child stderr, even on failure.
            p.ErrorDataReceived+=(_,_)=>{};
            p.BeginErrorReadLine();
            if(await AnnounceAsync(p,request,token))return true;
            await StopCoreAsync();return false;
        }
        catch(Exception ex) when(ex is IOException or OperationCanceledException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {await StopCoreAsync();return false;}
        finally{serial.Release();}
    }

    private async Task<bool> AnnounceAsync(Process process,Startup request,CancellationToken token)
    {
        using CancellationTokenSource deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        await process.StandardInput.WriteLineAsync(request.Envelope.AsMemory(),deadline.Token);
        await process.StandardInput.FlushAsync(deadline.Token);
        string? frame=await ReadFrameAsync(process.StandardOutput,deadline.Token);
        if(frame is null||!TryParse(frame,request.Upstream,out int localPort,out string? localPassword)||
           process.HasExited||deadline.IsCancellationRequested||
           (request.ReservedPort!=0&&request.ReservedPort!=localPort))return false;
        port=localPort;
        password=localPassword;
        SkipBrowserPassword=request.SkipPassword;
        paused=request.ReservedPort!=0;
        return true;
    }

    private static bool Token(string? value)
    {
        if(value is not {Length:43}||!value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_'))return false;
        byte[]? raw=null;
        try
        {
            raw=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+"=");
            return raw.Length==32 && Convert.ToBase64String(raw).TrimEnd('=').Replace('+','-').Replace('/','_')==value;
        }
        catch(FormatException){return false;}
        finally{if(raw is not null)CryptographicOperations.ZeroMemory(raw);}
    }

    private static async Task<string?> ReadFrameAsync(StreamReader reader,CancellationToken token)
    {
        var result=new StringBuilder(512);
        var one=new char[1];
        while(result.Length<=512)
        {
            if(await reader.ReadAsync(one.AsMemory(),token)!=1)return null;
            if(one[0]=='\n')return result.ToString().TrimEnd('\r');
            if(one[0]=='\0')return null;
            result.Append(one[0]);
        }
        return null;
    }

    internal static bool TryParse(string frame,string upstream,out int port,out string? password)
    {
        port=0;password=null;
        if(frame.Length>512)return false;
        try
        {
            using var json=JsonDocument.Parse(frame);
            if(json.RootElement.ValueKind!=JsonValueKind.Object)return false;
            var names=new HashSet<string>(StringComparer.Ordinal);
            foreach(var property in json.RootElement.EnumerateObject())
                if(!names.Add(property.Name)||property.Name is not ("state" or "host" or "port" or "username" or "password"))return false;
            if(names.Count!=5)return false;
            var properties=json.RootElement;
            if(properties.GetProperty("state").GetString()!="listening"||
                properties.GetProperty("host").GetString()!="127.0.0.1"||
                properties.GetProperty("username").GetString()!="mavpn"||
                !properties.GetProperty("port").TryGetInt32(out var value)||value is <1 or >65535)return false;
            var secret=properties.GetProperty("password").GetString();
            if(!Token(secret)||secret==upstream)return false;
            port=value;password=secret;return true;
        }
        catch(Exception ex) when(ex is JsonException or InvalidOperationException or KeyNotFoundException){return false;}
    }

    internal Task<bool> PauseAsync()=>SwitchAsync("pause",true,CancellationToken.None);
    internal Task<bool> ResumeAsync(int socksPort,string secret,CancellationToken token)
        =>socksPort is >0 and <=65535&&Token(secret)
            ?SwitchAsync(FormattableString.Invariant($"resume {socksPort} {secret}"),false,token)
            :Task.FromResult(false);

    private async Task<bool> SwitchAsync(string command,bool pause,CancellationToken token)
    {
        await serial.WaitAsync();
        try
        {
            if(!Bound||paused==pause||child is not {} process)return false;
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            await process.StandardInput.WriteLineAsync(command.AsMemory(),deadline.Token);
            await process.StandardInput.FlushAsync(deadline.Token);
            string? reply=await ReadFrameAsync(process.StandardOutput,deadline.Token);
            if(reply!=(pause?"paused":"resumed")||!Bound||deadline.IsCancellationRequested)return false;
            paused=pause;
            return true;
        }
        catch(Exception error) when(error is IOException or OperationCanceledException or InvalidOperationException)
        {return false;}
        finally{serial.Release();}
    }

    // Terminal pause: no forwarding may continue after a managed access
    // loss. Keep the listener bound, so an unrelated local process cannot
    // claim the old port while this application still owns proxy settings.
    // If pausing cannot be proven, stop the child rather than leave an
    // unverified forwarder running. The caller must retain the journal.
    internal async Task<bool> BlockAsync()
    {
        await serial.WaitAsync();
        try
        {
            var p=child;
            if(p is null)return true;
            if(blocked)
            {
                if(blockedConfirmed&&!p.HasExited)return true;
                // Do not permanently suppress cleanup after a failed ACK
                // or stop. Retry exact owned-child shutdown without ever
                // restoring OS settings or creating a new listener.
                return await StopCoreAsync();
            }
            blocked=true;
            password=null;
            try
            {
                if(p.HasExited)return await StopCoreAsync();
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(4));
                await p.StandardInput.WriteLineAsync("block".AsMemory(),deadline.Token);
                await p.StandardInput.FlushAsync(deadline.Token);
                var frame=await ReadFrameAsync(p.StandardOutput,deadline.Token);
                if(frame=="blocked"&&!p.HasExited){blockedConfirmed=true;return true;}
            }
            catch(Exception ex) when(ex is IOException or OperationCanceledException or InvalidOperationException or System.ComponentModel.Win32Exception){}
            return await StopCoreAsync();
        }
        finally{serial.Release();}
    }

    internal async Task<bool> StopAsync()
    {
        await serial.WaitAsync();
        try{return await StopCoreAsync();}
        finally{serial.Release();}
    }

    private async Task<bool> StopCoreAsync()
    {
        var p=child;
        port=0;password=null;blocked=true;blockedConfirmed=false;
        if(p is null)return true;
        try
        {
            try{p.StandardInput.Close();}catch(IOException){}
            if(!p.HasExited)
            {
                using var first=new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try{await p.WaitForExitAsync(first.Token);}
                catch(OperationCanceledException)
                {
                    if(!p.HasExited)p.Kill();
                    using var second=new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await p.WaitForExitAsync(second.Token);
                }
            }
            if(!p.HasExited)return false;
            p.Dispose();child=null;return true;
        }
        catch(Exception ex) when(ex is IOException or InvalidOperationException or OperationCanceledException or System.ComponentModel.Win32Exception){return false;}
    }
}
