using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Ma.Vpn.Desktop;

internal enum SystemProxyEnableOutcome
{
    Enabled, Unsupported, NoVerifiedTunnel, AdapterUnavailable, ProxyCheckFailed,
    ExistingPolicyConflict, RecoveryRequired, SettingsUnavailable
}

// Opt-in browser proxy candidate. No route, DNS, interface, service or
// driver changes. A working selected-app tunnel is a prerequisite. Normal
// disconnect restores the prior current-user default LAN proxy settings;
// a stale journal remains recoverable on the next explicit restore.
[SupportedOSPlatform("windows")]
internal sealed class WindowsSystemProxySession
{
    private readonly WindowsHttpProxyAdapter adapter=new();
    private readonly WindowsUserProxySettings settings=new();
    private WindowsUserProxyJournal? journal;
    private UserProxyOwnership? ownership;
    private LocalSocksAccess? access;
    private readonly SystemProxyLifecycle lifecycle=new();

    internal bool PendingRecovery=>lifecycle.RequiresRecovery||ownership is not null||journal is not null||adapter.OwnsProcess;
    internal bool RecoveryRequired=>lifecycle.RequiresRecovery;
    internal bool ForwardingStopUnconfirmed=>lifecycle.ForwardingStopUnconfirmed;
    internal bool Paused=>lifecycle.Paused;
    internal bool CanWait=>Paused&&ownership is {} record&&adapter.Reserved(record.Port)&&StillOwned(record);

    private bool StillOwned(UserProxyOwnership record)=>
        journal is not null&&journal.OwnerScope==record.OwnerScope&&journal.TryLoad(out UserProxyOwnership? saved)&&
        saved==record&&record.Applied.SameOptions(settings.Read());

    internal async Task<bool> PauseAsync()
    {
        if(Paused)return CanWait;
        if(!lifecycle.Active||ownership is not {} record||record.Port!=adapter.Port)return false;
        access=null;
        return lifecycle.RecordPause(await adapter.PauseAsync()&&adapter.Reserved(record.Port)&&StillOwned(record));
    }

    internal async Task<bool> ResumeAsync(ManagedTunnelRunner runner,CancellationToken token)
    {
        if(!CanWait||runner.WindowsLocalAccess is not {} local||token.IsCancellationRequested)return false;
        bool resumed=await adapter.ResumeAsync(local.Port,local.Password,token);
        if(!lifecycle.RecordResume(resumed&&!token.IsCancellationRequested&&runner.WindowsLocalAccess==local&&
            ownership is {} record&&adapter.Port==record.Port&&StillOwned(record)))return false;
        access=local;
        return true;
    }
    internal bool Configured(ManagedTunnelRunner runner)=>
        lifecycle.Active&&ownership is {} record&&adapter.Running&&runner.Running&&access is {} activeAccess&&runner.WindowsLocalAccess==activeAccess&&record.Applied.SameOptions(settings.Read());
    internal string? Password(ManagedTunnelRunner runner)=>Configured(runner)?adapter.LocalProxyPassword:null;

    internal bool SkipBrowserPassword=>adapter.SkipBrowserPassword;

    internal async Task<SystemProxyEnableOutcome> EnableAsync(ManagedTunnelRunner runner,bool confirmedReplace,bool skipBrowserPassword,CancellationToken token)
    {
        if(!OperatingSystem.IsWindows()||RuntimeInformation.ProcessArchitecture!=Architecture.X64)
            return SystemProxyEnableOutcome.Unsupported;
        if(!runner.Running||runner.WindowsLocalAccess is not {} local)return SystemProxyEnableOutcome.NoVerifiedTunnel;
        if(!lifecycle.CanEnable||PendingRecovery)return SystemProxyEnableOutcome.RecoveryRequired;
        var initial=settings.Read();
        if(initial is null||!initial.IsSane)return SystemProxyEnableOutcome.SettingsUnavailable;
        if(initial.HasExistingPolicy&&!confirmedReplace)return SystemProxyEnableOutcome.ExistingPolicyConflict;
        var keep=false;
        try
        {
            if(!await adapter.StartAsync(local.Port,local.Password,token,skipBrowserPassword))
            {
                if(adapter.OwnsProcess){lifecycle.RequireRecovery();await BlockUnexpectedAsync();return SystemProxyEnableOutcome.RecoveryRequired;}
                return SystemProxyEnableOutcome.AdapterUnavailable;
            }
            bool proxyTrafficVerified=adapter.SkipBrowserPassword==skipBrowserPassword&&await VerifyProxyTrafficAsync(token);
            if(!proxyTrafficVerified||!runner.Running||runner.WindowsLocalAccess!=local)
                return SystemProxyEnableOutcome.ProxyCheckFailed;
            journal=WindowsUserProxyJournal.OpenDefault();
            var sessionId=Guid.NewGuid();
            var transaction=new SystemProxyTransaction(settings,journal);
            // Do not infer native setting ownership from a tunnel ACK.
            if(!runner.Running||runner.WindowsLocalAccess!=local||!adapter.Running)
                return SystemProxyEnableOutcome.NoVerifiedTunnel;
            token.ThrowIfCancellationRequested();
            var result=transaction.Acquire(journal.OwnerScope,sessionId,
                new IPEndPoint(IPAddress.Loopback,adapter.Port),proxyTrafficVerified,
                replaceExistingPolicy:confirmedReplace);
            if(!journal.TryLoad(out ownership))
            {
                keep=true;lifecycle.RequireRecovery();await BlockUnexpectedAsync();return SystemProxyEnableOutcome.RecoveryRequired;
            }
            if(result!=SystemProxyTransactionResult.Acquired||ownership is null)
            {
                keep=ownership is not null;
                if(keep){lifecycle.RequireRecovery();await BlockUnexpectedAsync();}
                return result==SystemProxyTransactionResult.ExistingPolicyConflict
                    ? SystemProxyEnableOutcome.ExistingPolicyConflict
                    : keep?SystemProxyEnableOutcome.RecoveryRequired:SystemProxyEnableOutcome.SettingsUnavailable;
            }
            access=local;
            keep=true;
            if(!runner.Running||runner.WindowsLocalAccess!=local||!adapter.Running)
            {
                lifecycle.RequireRecovery();
                await BlockUnexpectedAsync();
                return SystemProxyEnableOutcome.RecoveryRequired;
            }
            lifecycle.MarkApplied();
            return SystemProxyEnableOutcome.Enabled;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or OperationCanceledException or System.Security.SecurityException)
        {lifecycle.RequireRecovery();return SystemProxyEnableOutcome.RecoveryRequired;}
        finally
        {
            if(!keep)
            {
                // A failed post-write read is ambiguous. Never discard an
                // unreadable durable record or claim the settings restored.
                if(journal is not null && (!journal.TryLoad(out ownership)||ownership is not null))keep=true;
                if(keep)
                {
                    lifecycle.RequireRecovery();
                    await BlockUnexpectedAsync();
                }
                else
                {
                    journal?.Dispose();journal=null;
                    var stopped=await adapter.StopAsync();
                    lifecycle.RecordContainment(stopped);
                    if(!stopped)lifecycle.RequireRecovery();
                }
            }
        }
    }

    internal async Task<bool> InspectAsync(bool resumeOwned,CancellationToken token)
    {
        try
        {
            journal??=WindowsUserProxyJournal.OpenDefault();
            if(!journal.TryLoad(out var record))
            {lifecycle.RecordInspection(false,false);return false;}
            ownership=record;
            if(resumeOwned&&record is not null)
            {
                bool verified=!adapter.OwnsProcess&&StillOwned(record)&&
                    await adapter.ReserveAsync(record.Port,token)&&adapter.Reserved(record.Port)&&
                    !token.IsCancellationRequested&&StillOwned(record);
                if(lifecycle.RecordStartupReservation(verified))return true;
                await BlockUnexpectedAsync();
                return false;
            }
            lifecycle.RecordInspection(true,record is not null||adapter.OwnsProcess);
            if(!lifecycle.CanEnable)return false;
            journal.Dispose();journal=null;
            return true;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or OperationCanceledException)
        {await BlockUnexpectedAsync();return false;}
    }

    // An unexpected engine/adapter loss is not authorization for ordinary
    // Internet routing. Terminally pause local forwarding and retain our
    // exact journal and current OS options until an explicit restore.
    internal async Task<bool> BlockUnexpectedAsync()
    {
        if(!PendingRecovery)return true;
        lifecycle.RequireRecovery();access=null;
        try{var contained=await adapter.BlockAsync();lifecycle.RecordContainment(contained);return contained;}
        catch(Exception){lifecycle.RecordContainment(false);return false;}
    }

    private async Task<bool> VerifyProxyTrafficAsync(CancellationToken token)
    {
        if(!adapter.Running)return false;
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var proxy=new WebProxy(FormattableString.Invariant($"http://127.0.0.1:{adapter.Port}"))
            {BypassProxyOnLocal=false};
            if(!adapter.SkipBrowserPassword)
            {
                if(adapter.LocalProxyPassword is not {} secret)return false;
                proxy.Credentials=new NetworkCredential("mavpn",secret);
            }
            using var handler=new HttpClientHandler{UseProxy=true,Proxy=proxy,AllowAutoRedirect=false,UseCookies=false};
            using var client=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(10)};
            using var result=await client.GetAsync("https://example.com/",HttpCompletionOption.ResponseHeadersRead,timeout.Token);
            return result.StatusCode==HttpStatusCode.OK&&adapter.Running;
        }
        catch(Exception ex) when(ex is HttpRequestException or OperationCanceledException or IOException){return false;}
    }

    // Only the exact recorded, still-owned settings may be restored.
    // An external writer's conflicting policy remains untouched.
    internal async Task<bool> RestoreAsync()
    {
        try
        {
            journal??=WindowsUserProxyJournal.OpenDefault();
            if(!journal.TryLoad(out var record)){lifecycle.RequireRecovery();await BlockUnexpectedAsync();return false;}
            if(record is not null)
            {
                ownership=record;
                var result=new SystemProxyTransaction(settings,journal).Recover(journal.OwnerScope,record.SessionId);
                if(result is not (SystemProxyTransactionResult.Restored or SystemProxyTransactionResult.AlreadyRestored))
                {lifecycle.RequireRecovery();await BlockUnexpectedAsync();return false;}
            }
            ownership=null;access=null;
            journal.Dispose();journal=null;
            var stopped=await adapter.StopAsync();
            lifecycle.RecordExplicitRestore(stopped);
            return stopped;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {lifecycle.RequireRecovery();await BlockUnexpectedAsync();return false;}
    }
}
