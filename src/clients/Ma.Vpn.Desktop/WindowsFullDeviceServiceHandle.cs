using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

namespace Ma.Vpn.Desktop;

// Pure identity policy. Exact command line (including quotes and zero
// arguments) and SCM own-process, manual LocalSystem configuration are
// part of the controller protocol, not values chosen by the desktop UI.
internal static class FullDeviceServiceIdentityPolicy
{
    internal static bool MatchesConfiguration(string expectedPath,uint serviceType,uint startType,string? account,string? commandLine) =>
        serviceType==0x10 && startType==3 &&
        (string.Equals(account,"LocalSystem",StringComparison.OrdinalIgnoreCase) ||
         string.Equals(account,@"NT AUTHORITY\SYSTEM",StringComparison.OrdinalIgnoreCase)) &&
        string.Equals(commandLine,"\""+expectedPath+"\"",StringComparison.OrdinalIgnoreCase);

    internal static bool MatchesRunningStatus(uint serviceType,uint currentState,uint flags,uint pid) =>
        serviceType==0x10 && currentState==4 && flags==0 && pid>4;

    internal static bool MatchesImage(string expectedPath,string? actualPath) =>
        string.Equals(expectedPath,actualPath,StringComparison.OrdinalIgnoreCase);

    internal static bool ValidSha256(string? pin) => pin is {Length:64} && pin.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f');
}

// The SCM call returning success is not confirmation that the service
// stopped. Keep observation and dispatch separate and permit at most one
// control request per attempt. A restarted/reconfigured service, an exited
// process still reported RUNNING, or an inaccessible observation is not
// evidence of a safe stop. These outcomes say nothing about guard recovery.
internal enum FullDeviceServiceStopResult { Stopped, Denied, TimedOut, Canceled, Unconfirmed }

internal static class FullDeviceServiceStopPolicy
{
    internal enum Dispatch { Accepted, Denied, TimedOut, Unconfirmed, Canceled }
    internal readonly record struct Observation(uint Type,uint State,uint Flags,uint Pid,bool AcceptsStop,
        bool HeldProcessMatches,bool HeldProcessExited);

    // Polling is bounded by the caller's deadline. A fake observation and
    // dispatch can exercise the exact production decision loop without SCM.
    internal static async Task<FullDeviceServiceStopResult> ObserveAndStopAsync(uint expectedPid,
        Func<Observation?> observe,Func<Dispatch> dispatch,CancellationToken token)
    {
        bool issued=false,transitionObserved=false;
        if(expectedPid<=4)return FullDeviceServiceStopResult.Unconfirmed;
        try
        {
            while(true)
            {
                token.ThrowIfCancellationRequested();
                var current=observe();
                token.ThrowIfCancellationRequested();
                if(current is not {Type:0x10,Flags:0} status ||
                   status.HeldProcessMatches==status.HeldProcessExited)
                    return FullDeviceServiceStopResult.Unconfirmed;
                switch(status.State)
                {
                    case 1: // SERVICE_STOPPED: PID is not meaningful.
                        if(status.HeldProcessExited)return FullDeviceServiceStopResult.Stopped;
                        transitionObserved=true;
                        break;
                    case 3: // SERVICE_STOP_PENDING: PID may be unavailable.
                        if(status.Pid!=0 && status.Pid!=expectedPid)return FullDeviceServiceStopResult.Unconfirmed;
                        transitionObserved=true;
                        break;
                    case 4: // SERVICE_RUNNING: exact still-live held process.
                        if(status.Pid!=expectedPid || !status.HeldProcessMatches || transitionObserved)
                            return FullDeviceServiceStopResult.Unconfirmed;
                        if(!issued)
                        {
                            if(!status.AcceptsStop)return FullDeviceServiceStopResult.Unconfirmed;
                            token.ThrowIfCancellationRequested();
                            issued=true;
                            switch(dispatch())
                            {
                                case Dispatch.Accepted:break; // not proof of process exit
                                case Dispatch.Denied:return FullDeviceServiceStopResult.Denied;
                                case Dispatch.TimedOut:return FullDeviceServiceStopResult.TimedOut;
                                case Dispatch.Canceled:return FullDeviceServiceStopResult.Canceled;
                                default:return FullDeviceServiceStopResult.Unconfirmed;
                            }
                        }
                        break;
                    default:return FullDeviceServiceStopResult.Unconfirmed;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(100),token).ConfigureAwait(false);
            }
        }
        catch(OperationCanceledException){return FullDeviceServiceStopResult.Canceled;}
        catch(Exception){return FullDeviceServiceStopResult.Unconfirmed;}
    }
}

// Read-only discovery (except for the explicit, separately permitted stop
// callback below) of the fixed, separately installed service. The UI
// cannot supply a path, PID, pipe, expected digest or control origin. No
// release pin exists yet; until a reviewed publisher-signed release pins
// the exact binary and its origin, discovery is intentionally unavailable.
// The eventual trusted pin must be compiled into this desktop artifact,
// not read from an adjacent mutable file, arguments, or the registry.
[SupportedOSPlatform("windows")]
internal sealed class WindowsFullDeviceServiceHandle : IDisposable
{
    private sealed record PublishedArtifact(string Sha256,string ApprovedOrigin);
    private static readonly PublishedArtifact? TrustedRelease=null;

    private const uint ReadControl=0x20000;
    private const uint Synchronize=0x100000;
    private const uint FileReadAttributes=0x80;
    private const uint GenericRead=0x80000000;
    private const uint OpenExisting=3;
    private const uint FileShareRead=1,FileShareWrite=2;
    private const uint FileFlagBackupSemantics=0x02000000,FileFlagOpenReparsePoint=0x00200000;
    private const uint FileAttributeDirectory=0x10,FileAttributeReparsePoint=0x400;
    private const uint ScManagerConnect=1,ServiceQueryConfig=1,ServiceQueryStatus=4,ServiceStop=0x20;
    private const uint ServiceControlStop=1,ServiceAcceptStop=1;
    private const uint ProcessQueryLimitedInformation=0x1000;
    private const uint WaitSignaled=0,WaitTimeout=258;
    private const uint OwnerAndDaclSecurityInformation=5;
    private const int FileAttributeTagInfo=9,ScStatusProcessInfo=0;
    private const int SeFileObject=1,SeService=2;
    private const int ErrorInsufficientBuffer=122,ErrorAccessDenied=5,ErrorServiceRequestTimeout=1053;
    private const int MaxPathChars=32767,MaxConfigBytes=65536,MaxSecurityBytes=65536;
    private const uint StandardMutation=0x10000|0x40000|0x80000|0x02000000|0x10000000|0x40000000;
    private const uint FileMutation=StandardMutation|0x2|0x4|0x10|0x40|0x100;
    private const uint AncestorMutation=FileMutation&~0x6u;
    // Generic execute maps to service start/stop/pause/control.
    private const uint ServiceMutation=StandardMutation|0x20000000|0x2|0x10|0x20|0x40|0x100;
    private static readonly string[] TrustedOwners=[
        "S-1-5-18", // SYSTEM
        "S-1-5-32-544", // Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // TrustedInstaller
    ];

    private sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeServiceHandle():base(true){}
        protected override bool ReleaseHandle()=>CloseServiceHandle(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        internal uint Type,Start,ErrorControl;
        internal IntPtr BinaryPath,LoadOrderGroup;
        internal uint Tag;
        internal IntPtr Dependencies,StartName,DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint Type,State,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint,ProcessId,Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceControlStatus
    {
        internal uint Type,State,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag
    {
        internal uint Attributes,Tag;
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeServiceHandle OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeServiceHandle OpenService(SafeServiceHandle manager,string serviceName,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(SafeServiceHandle service,IntPtr buffer,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(SafeServiceHandle service,int infoLevel,out ServiceStatus status,uint size,out uint needed);

    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(SafeServiceHandle service,uint control,out ServiceControlStatus status);

    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern SafeProcessHandle OpenProcess(uint access,[MarshalAs(UnmanagedType.Bool)]bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process,uint milliseconds);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process,uint flags,StringBuilder name,ref uint length);

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int infoClass,out AttributeTag info,uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle,StringBuilder path,uint chars,uint flags);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeHandle handle,int objectType,uint information,out IntPtr owner,out IntPtr group,
        out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr pointer);

    private readonly SafeServiceHandle service;
    private readonly SafeProcessHandle process;
    private readonly List<SafeFileHandle> directories;
    private readonly FileStream binary;
    private readonly string expectedPath,approvedOrigin;
    private int disposed,stopRequested;
    private readonly object stopGate=new();
    private Task<FullDeviceServiceStopResult>? activeStop;
    internal uint ProcessId {get;}

    private WindowsFullDeviceServiceHandle(SafeServiceHandle service,SafeProcessHandle process,uint pid,
        List<SafeFileHandle> directories,FileStream binary,string expectedPath,string approvedOrigin)
    {
        this.service=service;
        this.process=process;
        ProcessId=pid;
        this.directories=directories;
        this.binary=binary;
        this.expectedPath=expectedPath;
        this.approvedOrigin=approvedOrigin;
    }

    internal static WindowsFullDeviceServiceHandle? TryOpen()
    {
        if(!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture!=Architecture.X64 ||
           RuntimeInformation.ProcessArchitecture!=Architecture.X64 ||
           TrustedRelease is not {} release || !FullDeviceServiceIdentityPolicy.ValidSha256(release.Sha256) ||
           !Uri.TryCreate(release.ApprovedOrigin,UriKind.Absolute,out var origin) ||
           origin.Scheme!="https" || origin.UserInfo!="" || origin.AbsolutePath!="/" ||
           origin.Query!="" || origin.Fragment!="" || !origin.IsDefaultPort) return null;

        SafeServiceHandle? service=null;
        SafeProcessHandle? process=null;
        SafeFileHandle? file=null;
        FileStream? binary=null;
        var directories=new List<SafeFileHandle>();
        try
        {
            // Known folder lookup, not the environment's ProgramFiles.
            // No UNC share, device path, relative string or path alias.
            var programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if(!Path.IsPathFullyQualified(programFiles) ||
               Path.GetPathRoot(programFiles) is not {Length:3} root ||
               !char.IsAsciiLetter(root[0]) || root[1]!=':' || root[2]!='\\' ||
               !string.Equals(Path.GetFullPath(programFiles),programFiles,StringComparison.OrdinalIgnoreCase))return null;
            var expected=Path.Combine(programFiles,"Ma.VPN","FullDeviceCandidate","mavpn-full-device-service.exe");
            using var manager=OpenSCManager(null,null,ScManagerConnect);
            if(manager.IsInvalid)return null;
            service=OpenService(manager,ManagedFullDeviceAuthorization.ServiceName,ServiceQueryConfig|ServiceQueryStatus|ReadControl);
            if(service.IsInvalid || !SecurityMatches(service,SeService,ServiceMutation) ||
               !ConfigMatches(service,expected) || !TryRunningPid(service,out var pid))return null;

            // Hold the original process object, not just its recyclable PID.
            // QUERY_LIMITED_INFORMATION + SYNCHRONIZE only, no mutation.
            process=OpenProcess(ProcessQueryLimitedInformation|Synchronize,false,pid);
            if(process.IsInvalid || !ProcessMatches(process,pid,expected))return null;

            // Reject reparse points for all path components, including
            // any custom parent of Program Files. Hold handles without
            // delete sharing to prevent path replacement while in use.
            // Ancestors before Program Files may permit adding siblings
            // (e.g. the normal volume root); not destructive mutation.
            var chain=new Stack<string>();
            for(DirectoryInfo? directory=new DirectoryInfo(Path.GetDirectoryName(expected)!);directory is not null;directory=directory.Parent)
                chain.Push(directory.FullName);
            var strict=false;
            while(chain.TryPop(out var dir))
            {
                if(string.Equals(dir,programFiles,StringComparison.OrdinalIgnoreCase))strict=true;
                var held=OpenPath(dir,true,strict?FileMutation:AncestorMutation);
                if(held is null)return null;
                directories.Add(held);
            }
            if(!strict)return null;
            file=OpenPath(expected,false,FileMutation);
            if(file is null)return null;
            // Keep the opened executable handle alive, with no write or
            // delete sharing. Its digest is compared to the independently
            // compiled publisher-authorized pin, never a self-asserted hash.
            binary=new FileStream(file,FileAccess.Read);
            file=null; // ownership transferred
            if(binary.Length<=0 || binary.Length>128L*1024*1024 ||
               !CryptographicOperations.FixedTimeEquals(SHA256.HashData(binary),Convert.FromHexString(release.Sha256)))
                return null;

            // Revalidate after the relatively expensive file check.
            if(!ConfigMatches(service,expected) || !TryRunningPid(service,out var current) ||
               current!=pid || !ProcessMatches(process,pid,expected))return null;

            var result=new WindowsFullDeviceServiceHandle(service,process,pid,directories,binary,expected,origin.AbsoluteUri);
            service=null;process=null;binary=null;directories=[];
            return result;
        }
        catch(Exception){return null;} // fixed unavailable result; do not log paths/identifiers
        finally
        {
            binary?.Dispose();file?.Dispose();
            for(var i=directories.Count-1;i>=0;i--)directories[i].Dispose();
            process?.Dispose();service?.Dispose();
        }
    }

    // Only the already verified active SCM service and held process may
    // receive a signed broker request. Any stopped/reconfigured service or
    // process exit refuses subsequent requests, including post-pipe check.
    internal bool IsTrusted() =>
        Volatile.Read(ref stopRequested)==0 && IsSameRunningService() && Volatile.Read(ref stopRequested)==0;

    private bool IsSameRunningService()
    {
        if(Volatile.Read(ref disposed)!=0)return false;
        try
        {
            return !service.IsInvalid && !service.IsClosed && !process.IsInvalid && !process.IsClosed &&
                   SecurityMatches(service,SeService,ServiceMutation) &&
                   ConfigMatches(service,expectedPath) && TryRunningPid(service,out var pid) &&
                   pid==ProcessId && ProcessMatches(process,ProcessId,expectedPath);
        }
        catch(Exception){return false;}
    }

    internal async Task<ManagedFullDeviceAuthorization.Reply?> ExchangeSignedAsync(
        ManagedDeviceSession identity,string operation,CancellationToken token)
    {
        if(operation is not ("status" or "lease") || token.IsCancellationRequested || !IsTrusted())return null;
        try
        {
            var envelope=await identity.PrepareBrokerEnvelopeAsync(approvedOrigin,operation,token);
            if(envelope is null)return null;
            var reply=await WindowsBrokerPipe.ExchangeAsync(this,envelope,token);
            return reply is null?null:new(reply.Connection,reply.Region);
        }
        catch(Exception){return null;}
    }

    // This factory is used only by the explicit candidate session. Neither
    // discovery, disposal nor ordinary status polling issues SCM controls.
    // The coordinator invokes the stop callback on explicit cancellation or
    // terminal authorization refusal. Positive confirmation is service
    // termination only; it is not evidence that the kernel guard cleared.
    internal ManagedFullDeviceAuthorization CreateAuthorization(ManagedDeviceSession identity) =>
        new((operation,token)=>ExchangeSignedAsync(identity,operation,token),
            async token=>await StopVerifiedAsync(token).ConfigureAwait(false)==FullDeviceServiceStopResult.Stopped);

    // ControlService is synchronous and may block in SCM for up to 30s.
    // Bound the caller's wait independently. Once dispatched, an OS
    // control cannot be unsent; timeouts remain unconfirmed, and while one
    // invocation is outstanding a retry cannot queue a second control.
    internal async Task<FullDeviceServiceStopResult> StopVerifiedAsync(CancellationToken token)
    {
        // A terminal stop request fences all further signed exchanges on
        // this instance even when stop permission or proof is unavailable.
        // The separate stop path can still revalidate SCM for an explicit retry.
        Interlocked.Exchange(ref stopRequested,1);
        if(token.IsCancellationRequested)return FullDeviceServiceStopResult.Canceled;
        if(Volatile.Read(ref disposed)!=0)return FullDeviceServiceStopResult.Unconfirmed;
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(9));
        using var work=CancellationTokenSource.CreateLinkedTokenSource(token,limit.Token);
        Task<FullDeviceServiceStopResult> attempt;
        lock(stopGate)
        {
            if(activeStop is {IsCompleted:false})return FullDeviceServiceStopResult.Unconfirmed;
            if(work.Token.IsCancellationRequested)
                return token.IsCancellationRequested?FullDeviceServiceStopResult.Canceled:FullDeviceServiceStopResult.TimedOut;
            var cancellation=work.Token;
            attempt=Task.Run(()=>StopCoreAsync(cancellation),CancellationToken.None);
            activeStop=attempt;
        }
        try
        {
            var result=await attempt.WaitAsync(work.Token).ConfigureAwait(false);
            return token.IsCancellationRequested?FullDeviceServiceStopResult.Canceled:
                limit.IsCancellationRequested?FullDeviceServiceStopResult.TimedOut:result;
        }
        catch(OperationCanceledException)
        {
            return token.IsCancellationRequested?FullDeviceServiceStopResult.Canceled:FullDeviceServiceStopResult.TimedOut;
        }
        catch(Exception){return FullDeviceServiceStopResult.Unconfirmed;}
    }

    private async Task<FullDeviceServiceStopResult> StopCoreAsync(CancellationToken token)
    {
        if(token.IsCancellationRequested)return FullDeviceServiceStopResult.Canceled;
        if(Volatile.Read(ref disposed)!=0)return FullDeviceServiceStopResult.Unconfirmed;
        try
        {
            // Obtain only SCM connect and the fixed service's query,
            // read-control and stop rights. SCM checks the current
            // caller's effective token. No elevation, token manipulation
            // or generic process termination is used.
            using var manager=OpenSCManager(null,null,ScManagerConnect);
            if(manager.IsInvalid)
                return Marshal.GetLastPInvokeError()==ErrorAccessDenied?FullDeviceServiceStopResult.Denied:FullDeviceServiceStopResult.Unconfirmed;
            using var stop=OpenService(manager,ManagedFullDeviceAuthorization.ServiceName,
                ServiceQueryConfig|ServiceQueryStatus|ReadControl|ServiceStop);
            if(stop.IsInvalid)
                return Marshal.GetLastPInvokeError()==ErrorAccessDenied?FullDeviceServiceStopResult.Denied:FullDeviceServiceStopResult.Unconfirmed;

            bool ConfigurationMatches() =>
                Volatile.Read(ref disposed)==0 &&
                !service.IsInvalid && !service.IsClosed && !process.IsInvalid && !process.IsClosed &&
                SecurityMatches(service,SeService,ServiceMutation) &&
                SecurityMatches(stop,SeService,ServiceMutation) &&
                ConfigMatches(service,expectedPath) && ConfigMatches(stop,expectedPath);

            FullDeviceServiceStopPolicy.Observation? Observe()
            {
                if(!ConfigurationMatches() ||
                   !QueryServiceStatusEx(stop,ScStatusProcessInfo,out var status,(uint)Marshal.SizeOf<ServiceStatus>(),out _))
                    return null;
                // Query the originally held process object, never open
                // the observed PID or follow a replacement service.
                var wait=WaitForSingleObject(process,0);
                if(wait is not (WaitSignaled or WaitTimeout))return null;
                var exited=wait==WaitSignaled;
                // STOPPED observed before the process-exit check is not
                // sufficient: confirm SCM state again after that check.
                // A restart/refusal between observations remains unknown.
                if(status.State==1 && exited &&
                   (!ConfigurationMatches() ||
                    !QueryServiceStatusEx(stop,ScStatusProcessInfo,out status,(uint)Marshal.SizeOf<ServiceStatus>(),out _)))
                    return null;
                return new(status.Type,status.State,status.Flags,status.ProcessId,
                    (status.ControlsAccepted&ServiceAcceptStop)!=0,
                    !exited && ProcessMatches(process,ProcessId,expectedPath),exited);
            }

            FullDeviceServiceStopPolicy.Dispatch RequestStop()
            {
                // Narrow the non-atomic SCM query/control interval: verify
                // both handles/config, live held PID and STOP acceptance
                // again immediately before dispatch. Trust excludes
                // concurrently mutating privileged administrators.
                if(token.IsCancellationRequested)return FullDeviceServiceStopPolicy.Dispatch.Canceled;
                if(!IsSameRunningService() || Observe() is not {Type:0x10,State:4,Flags:0,
                        HeldProcessMatches:true,HeldProcessExited:false,AcceptsStop:true} before ||
                   before.Pid!=ProcessId)
                    return FullDeviceServiceStopPolicy.Dispatch.Unconfirmed;
                if(token.IsCancellationRequested || Volatile.Read(ref disposed)!=0)
                    return FullDeviceServiceStopPolicy.Dispatch.Canceled;
                if(ControlService(stop,ServiceControlStop,out _))return FullDeviceServiceStopPolicy.Dispatch.Accepted;
                return Marshal.GetLastPInvokeError() switch
                {
                    ErrorAccessDenied=>FullDeviceServiceStopPolicy.Dispatch.Denied,
                    ErrorServiceRequestTimeout=>FullDeviceServiceStopPolicy.Dispatch.TimedOut,
                    _=>FullDeviceServiceStopPolicy.Dispatch.Unconfirmed
                };
            }

            return await FullDeviceServiceStopPolicy.ObserveAndStopAsync(ProcessId,Observe,RequestStop,token).ConfigureAwait(false);
        }
        catch(OperationCanceledException){return FullDeviceServiceStopResult.Canceled;}
        catch(Exception){return FullDeviceServiceStopResult.Unconfirmed;}
    }

    private static bool ConfigMatches(SafeServiceHandle service,string expected)
    {
        if(QueryServiceConfig(service,IntPtr.Zero,0,out var needed) || Marshal.GetLastPInvokeError()!=ErrorInsufficientBuffer ||
           needed<Marshal.SizeOf<ServiceConfig>() || needed>MaxConfigBytes)return false;
        var buffer=Marshal.AllocHGlobal((int)needed);
        try
        {
            if(!QueryServiceConfig(service,buffer,needed,out _))return false;
            var config=Marshal.PtrToStructure<ServiceConfig>(buffer);
            var account=BoundedString(buffer,needed,config.StartName);
            var command=BoundedString(buffer,needed,config.BinaryPath);
            return FullDeviceServiceIdentityPolicy.MatchesConfiguration(expected,config.Type,config.Start,account,command);
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }

    private static string? BoundedString(IntPtr buffer,uint size,IntPtr value)
    {
        var offset=value.ToInt64()-buffer.ToInt64();
        if(offset<0 || offset>=size || (offset&1)!=0)return null;
        var chars=((long)size-offset)/2;
        for(var i=0;i<chars;i++)
            if(Marshal.ReadInt16(value,i*2)==0)return Marshal.PtrToStringUni(value,i);
        return null;
    }

    private static bool TryRunningPid(SafeServiceHandle service,out uint pid)
    {
        pid=0;
        var size=(uint)Marshal.SizeOf<ServiceStatus>();
        if(!QueryServiceStatusEx(service,ScStatusProcessInfo,out var status,size,out _) ||
           !FullDeviceServiceIdentityPolicy.MatchesRunningStatus(status.Type,status.State,status.Flags,status.ProcessId))return false;
        pid=status.ProcessId;
        return true;
    }

    private static bool ProcessMatches(SafeProcessHandle process,uint pid,string expectedPath)
    {
        if(WaitForSingleObject(process,0)!=WaitTimeout || GetProcessId(process)!=pid)return false;
        var path=new StringBuilder(MaxPathChars);
        var length=(uint)path.Capacity;
        return QueryFullProcessImageName(process,0,path,ref length) && length>0 && length<path.Capacity &&
               FullDeviceServiceIdentityPolicy.MatchesImage(expectedPath,path.ToString()) &&
               WaitForSingleObject(process,0)==WaitTimeout;
    }

    private static SafeFileHandle? OpenPath(string path,bool directory,uint mutation)
    {
        var handle=CreateFile(path,directory?FileReadAttributes|ReadControl:GenericRead|ReadControl,
            directory?FileShareRead|FileShareWrite:FileShareRead,IntPtr.Zero,OpenExisting,
            FileFlagOpenReparsePoint|(directory?FileFlagBackupSemantics:0),IntPtr.Zero);
        var accepted=false;
        try
        {
            if(handle.IsInvalid || !GetFileInformationByHandleEx(handle,FileAttributeTagInfo,out var info,
                    (uint)Marshal.SizeOf<AttributeTag>()) ||
               ((info.Attributes&FileAttributeDirectory)!=0)!=directory ||
               (info.Attributes&FileAttributeReparsePoint)!=0 || info.Tag!=0)return null;
            var actual=new StringBuilder(MaxPathChars);
            var length=GetFinalPathNameByHandle(handle,actual,(uint)actual.Capacity,0);
            if(length==0 || length>=actual.Capacity ||
               !string.Equals(actual.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase) ||
               !SecurityMatches(handle,SeFileObject,mutation))return null;
            accepted=true;
            return handle;
        }
        finally{if(!accepted)handle.Dispose();}
    }

    private static bool SecurityMatches(SafeHandle handle,int objectType,uint mutation)
    {
        var descriptor=IntPtr.Zero;
        try
        {
            if(GetSecurityInfo(handle,objectType,OwnerAndDaclSecurityInformation,out _,out _,out _,out _,out descriptor)!=0 ||
               descriptor==IntPtr.Zero)return false;
            var size=GetSecurityDescriptorLength(descriptor);
            if(size<20 || size>MaxSecurityBytes)return false;
            var raw=new byte[size];
            Marshal.Copy(descriptor,raw,0,(int)size);
            var sd=new RawSecurityDescriptor(raw,0);
            if(sd.Owner is null || !TrustedOwners.Contains(sd.Owner.Value,StringComparer.Ordinal) ||
               (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0 ||
               sd.DiscretionaryAcl is not {} acl)return false; // null DACL grants all
            foreach(GenericAce entry in acl)
            {
                if((entry.AceFlags&AceFlags.InheritOnly)!=0)continue;
                // Refuse ambiguous/object/conditional ACEs rather than
                // attempting to compute a user's effective access.
                if(entry is not CommonAce ace || ace.IsCallback ||
                   ace.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))return false;
                if(ace.AceQualifier==AceQualifier.AccessAllowed &&
                   ((uint)ace.AccessMask&mutation)!=0 &&
                   !TrustedOwners.Contains(ace.SecurityIdentifier.Value,StringComparer.Ordinal))return false;
            }
            return true;
        }
        finally{if(descriptor!=IntPtr.Zero)LocalFree(descriptor);}
    }

    public void Dispose()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        binary.Dispose();
        for(var i=directories.Count-1;i>=0;i--)directories[i].Dispose();
        process.Dispose();service.Dispose();
    }
}
