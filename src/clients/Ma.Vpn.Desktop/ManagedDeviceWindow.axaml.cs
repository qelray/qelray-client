using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;
using Avalonia.Interactivity;
using Avalonia.Threading;

namespace Ma.Vpn.Desktop;

internal partial class ManagedDeviceWindow : Window
{
    private readonly ManagedDeviceSession session = new();
    private readonly ManagedTunnelRunner runner = new();
    private readonly WindowsSystemProxySession? systemProxy;
    private readonly ProxyWorkQueue proxyWork=new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly DispatcherTimer healthTimer = new() { Interval = TimeSpan.FromSeconds(ManagedTransportHealth.TickSeconds) };
    private bool busy, confirmForget, allowClose,networkWatch,explicitCloseRequested;
    private bool ProxyRecoveryRequired=>OperatingSystem.IsWindows()&&systemProxy?.RecoveryRequired==true;
    private bool ProxyForwardingStopUnconfirmed=>OperatingSystem.IsWindows()&&systemProxy?.ForwardingStopUnconfirmed==true;
    private bool ProxyHasState=>OperatingSystem.IsWindows()&&systemProxy?.PendingRecovery==true;
    private bool ProxyNeedsAttention=>OperatingSystem.IsWindows()&&systemProxy is {} proxy&&proxy.PendingRecovery&&
        !proxy.Configured(runner)&&!(reconnect.Wanted&&proxy.CanWait);
    private readonly ManagedShutdownIntent shutdown=new();
    private Window? closeOwnerAfterCleanup;
    private bool stopRequested=>shutdown.Requested;
    private readonly ManagedReconnectPolicy reconnect=new();
    private readonly EndpointTestJob endpointTestJob=new();
    private long? lastTestPoll;
    private CancellationTokenSource? attempt;
    private readonly ManagedTransportHealth transportHealth=new();
    private const string ProxyRecoveryMessage="System proxy recovery required. Qelray will not restore ordinary Internet settings automatically. Choose Restore before reconnecting.";

    public ManagedDeviceWindow() : this(standalone: false) { }

    internal ManagedDeviceWindow(bool standalone)
    {
        InitializeComponent();
        SubscriptionPanel.Account = session;
        Invitation.Submitted += Submit;
        if(standalone)CloseOrReturn.Content="Close";
        if(OperatingSystem.IsWindows())
        {
            AutoReconnect.IsChecked=true;UseUpstream.IsVisible=UpstreamAddress.IsVisible=UpstreamHelp.IsVisible=false;
            if(App.SystemProxyCandidateMode)
            {
                systemProxy=new WindowsSystemProxySession();
                SystemProxyPanel.IsVisible=true;
                RoutingScopeNotice.Text="System proxy covers only apps that honor Windows proxy settings.";
            }
        }
        Closing += OnClosing;
        timer.Tick += async (_, _) => await MonitorAsync();
        timer.Start();
        healthTimer.Tick+=async (_,_)=>await HealthTickAsync();
        healthTimer.Start();
        Opened += async (_, _) =>
        {
            StartNetworkWatch();
            if(OperatingSystem.IsWindows()&&systemProxy is {} proxy)
            {
                busy=true;
                bool clear=false;
                bool resume=App.ResumeOwnedProxy&&session.HasIdentity;
                using var startup=new CancellationTokenSource(TimeSpan.FromSeconds(12));
                attempt=startup;
                try{clear=await Task.Run(()=>OperatingSystem.IsWindows()?proxy.InspectAsync(resume,startup.Token):Task.FromResult(false));}
                catch(Exception){await proxy.BlockUnexpectedAsync();}
                finally{busy=false;attempt=null;}
                if(stopRequested){await StopOwnedAsync();return;}
                if(!clear){Paint(ProxyRecoveryMessage);return;}
                if(App.ResumeOwnedProxy&&!proxy.Paused){allowClose=true;Close();return;}
                if(proxy.Paused)
                {
                    reconnect.Begin(null);
                    Paint("Browser proxy paused. Checking authorized server assignment…");
                    await MonitorAsync();
                    return;
                }
                Paint(session.HasIdentity?"Saved device identity. Verify before use.":"No managed identity on this device.");
            }
            if(session.HasIdentity&&!busy)
            {
                if(OperatingSystem.IsWindows()&&!App.EndpointTestMode)await AutoStartAsync();
                else CheckIdentity(this,new RoutedEventArgs());
            }
        };
        Closed+=(_,_)=>{timer.Stop();healthTimer.Stop();StopNetworkWatch();};
        Paint(session.HasIdentity ? "Saved device identity. Verify before use." : "No managed identity on this device.");
    }

    private void StartNetworkWatch()
    {
        if(networkWatch)return;
        try{NetworkChange.NetworkAddressChanged+=OnNetworkChanged;networkWatch=true;}
        catch(Exception){/* Periodic bounded verification remains mandatory. */}
    }
    private void StopNetworkWatch()
    {
        if(!networkWatch)return;
        NetworkChange.NetworkAddressChanged-=OnNetworkChanged;
        networkWatch=false;
    }
    private void OnNetworkChanged(object? sender,EventArgs e)
    {
        Dispatcher.UIThread.Post(()=>
        {
            if(shutdown.Closing||stopRequested||!runner.Running)return;
            transportHealth.Clear();
            Paint("Network changed. Verifying current tunnel traffic…");
            if(!busy)_=MonitorAsync();
        });
    }

    private void Paint(string message)
    {
        var present = session.HasIdentity;
        var proxyRecovery=ProxyNeedsAttention;
        Message.Text = proxyRecovery&&!busy?(ProxyForwardingStopUnconfirmed?"Local proxy stop not confirmed; retrying. Do not assume protection.":ProxyRecoveryMessage):message;
        Invitation.IsEnabled = !busy && !stopRequested && !proxyRecovery && !present;
        Check.IsEnabled = !busy && !stopRequested && !proxyRecovery && present && !runner.OwnsProcess && !reconnect.Wanted;
        Forget.IsEnabled = !busy && !stopRequested && !proxyRecovery && present && !runner.OwnsProcess && !reconnect.Wanted;
        ConnectManaged.IsEnabled = !busy && !stopRequested && !proxyRecovery && present && session.ReadyToConnect && runner.EngineVerified && !runner.OwnsProcess && !reconnect.Wanted;
        DisconnectManaged.IsEnabled = runner.OwnsProcess || reconnect.Wanted;
        UseUpstream.IsEnabled = !OperatingSystem.IsWindows() && !busy && !stopRequested && !runner.OwnsProcess && !reconnect.Wanted;
        AutoReconnect.IsEnabled = !busy && !stopRequested && !proxyRecovery && !runner.OwnsProcess && !reconnect.Wanted;
        UpstreamAddress.IsEnabled = UseUpstream.IsEnabled && UseUpstream.IsChecked == true;
        Forget.Content = confirmForget ? "Confirm local forget" : "Forget local identity...";
        EnrollmentPanel.IsVisible = !present;
        SubscriptionPanel.ShowAccount(present);
        ConnectionPanel.IsVisible = present;
        EndpointTestPanel.IsVisible=App.EndpointTestMode&&present;
        RunEndpointTest.IsEnabled=App.EndpointTestMode&&!busy&&runner.Running&&!stopRequested;
        StatsPanel.IsVisible = ProtectionCard.IsVisible = Advanced.IsVisible = present;
        var stopping = stopRequested;
        DisconnectManaged.IsEnabled = proxyRecovery || stopRequested || runner.OwnsProcess || reconnect.Wanted || attempt is not null;
        DisconnectManaged.IsVisible = DisconnectManaged.IsEnabled;
        ConnectManaged.IsVisible = !DisconnectManaged.IsVisible;
        Check.IsVisible = !DisconnectManaged.IsVisible;
        DisconnectManaged.Content = proxyRecovery&&!busy ? "Restore & disconnect" : stopping ? (busy?"Stopping…":"Retry stop") : busy && attempt is not null && !runner.Running ? "Cancel connection" : "Disconnect";

        var connected = !proxyRecovery && !App.EndpointTestMode && transportHealth.Recent && runner.Running && !stopRequested &&
            (!OperatingSystem.IsWindows()||systemProxy?.Paused!=true);
        if (!runner.Running) transportHealth.Clear();
        SocketPath.Text = connected&&runner.ProxySocket is { } path ? "Selected-app private proxy: " + path : connected&&runner.ProxyCommand is not null ? "Private selected-app proxy is ready." : null;
        CopyManagedProxy.IsVisible=CopyManagedProxy.IsEnabled=connected&&runner.ProxyCommand is not null;
        StateTitle.Text = connected ? "Connected" : proxyRecovery&&!busy ? "Proxy recovery required" : stopping ? "Stopping" : !present ? "Get started" :
            runner.OwnsProcess ? (runner.Running?(App.EndpointTestMode?"Dedicated endpoint test":"Verifying connection"):"Connecting") : busy ? "Checking account" :
            reconnect.Wanted && !session.ReadyToConnect ? session.LastCheckTransient ? "Server unavailable" :
                session.AssignedRegion is null ? "Waiting for assignment" : "Waiting for authorization" :
            reconnect.Wanted ? "Reconnecting" : session.ReadyToConnect ? "Ready to connect" : "Not connected";
        var light = Application.Current?.RequestedThemeVariant == ThemeVariant.Light;
        var accent = Brush.Parse(light ? "#126C53" : "#8BE9C5");
        var neutral = Brush.Parse(light ? "#526179" : "#AAB7CD");
        StateShield.Foreground = StateMark.Foreground = connected ? accent : neutral;
        StateDisc.Fill = Brush.Parse(connected ? (light ? "#D9EFE4" : "#1B3C30") : (light ? "#E9EDF7" : "#242F45"));
        StateMark.Width = connected ? 21 : 15;
        StateMark.Height = connected ? 16 : 4;
        StateMark.Data = Geometry.Parse(connected ? "M0,8 L3,5 L8,10 L18,0 L21,3 L8,16 Z" : "M0,0 H18 V4 H0 Z");

        var region = session.AssignedRegion;
        RegionValue.Text = FriendlyRegion(region);
        RegionDetail.Text = region is null ? "Owner assignment" : connected ? "Active verified lease" : session.ReadyToConnect ? "Authorized" : "Awaiting provisioning";
        UpdateDuration(connected);
        TransportStatus.Text = connected ? "Hybrid tunnel verified" : runner.Running ? "Traffic not verified" : "Not connected";
        ProtectionDetail.Text = connected
            ? "Recent strict hybrid, tunnel DNS and verified HTTPS checks passed for the selected-app tunnel. This is not a full-device protection check."
            : "Traffic is not confirmed protected by Qelray.";
        if(OperatingSystem.IsWindows()&&systemProxy is {} proxy)
        {
            var configured=proxy.Configured(runner);
            var verified=connected&&configured;
            EnableSystemProxy.IsEnabled=connected&&!busy&&!proxy.PendingRecovery&&!configured;
            RestoreSystemProxy.IsEnabled=!stopRequested&&!proxyWork.Changing&&!proxyWork.RestorePending&&proxy.PendingRecovery;
            ReplaceProxyPolicy.IsEnabled=!busy&&!proxy.PendingRecovery;
            SkipBrowserPassword.IsEnabled=!busy&&!proxy.PendingRecovery;
            CopyProxyPassword.IsVisible=CopyProxyPassword.IsEnabled=verified&&!busy&&!proxy.SkipBrowserPassword;
            SystemProxyStatus.Text=verified
                ? proxy.SkipBrowserPassword
                    ? "System proxy verified. No local password required for this session."
                    : "System proxy verified. Proxy-aware browsers may request the local username and password."
                : proxy.Paused&&reconnect.Wanted&&!proxyRecovery
                    ? "Browser proxy paused. Waiting for a verified tunnel. Restoring settings can expose your local IP."
                : configured
                    ? "System proxy still configured. Traffic verification pending; do not assume protection."
                    : proxy.PendingRecovery
                    ? "Proxy recovery required. Browser connectivity may be unavailable; ordinary Internet settings will return only after you explicitly restore. Do not assume protection."
                    : "System proxy disabled. Connect and explicitly enable browser proxy mode.";
        }
        if(ProxyHasState)CloseOrReturn.Content="Close & restore";
        else if(OperatingSystem.IsWindows()&&systemProxy is not null)CloseOrReturn.Content="Close";
        ThemeToggle.Content = light ? "Dark mode" : "Light mode";
    }

    private void UpdateDuration(bool connected)
    {
        string value=connected && transportHealth.Duration is { } elapsed ? SessionDuration(elapsed) : "—";
        if(Duration.Text!=value)Duration.Text=value;
    }

    private static string SessionDuration(TimeSpan elapsed) => elapsed.ToString(elapsed.TotalDays >= 1 ? @"d\.hh\:mm\:ss" : @"hh\:mm\:ss", CultureInfo.InvariantCulture);

    private static string FriendlyRegion(string? code)
    {
        if (code is null) return "Unassigned";
        try { return new RegionInfo(code).EnglishName + " · " + code; }
        catch (ArgumentException) { return code; }
    }

    private void ToggleTheme(object? sender, RoutedEventArgs e)
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = app.RequestedThemeVariant == ThemeVariant.Light ? ThemeVariant.Dark : ThemeVariant.Light;
        Paint(Message.Text ?? "Managed account.");
    }

    private async void Submit(object? sender, RoutedEventArgs e)
    {
        if (busy || stopRequested || ProxyNeedsAttention || session.HasIdentity) return;
        busy = true;
        using var work=new CancellationTokenSource();attempt=work;
        Paint("Enrolling securely…");
        var ok = false;
        try { ok = await Invitation.SubmitAsync(session, work.Token); }
        catch (Exception) { /* Safe fixed diagnostics only. */ }
        finally { attempt=null;busy = false; }
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(ok ? "Device enrolled. Checking owner assignment." :
            "Sign-in not confirmed. Restart sign-in or check the invitation.");
        if(ok&&OperatingSystem.IsWindows()&&!App.EndpointTestMode)await AutoStartAsync();
    }

    private async Task<EndpointTestJob.Result?> CheckEndpointJobAsync(CancellationToken token,bool manual=false)
    {
        if(!App.EndpointTestMode||!runner.Running||stopRequested)return null;
        if(!manual&&lastTestPoll is long checkedAt&&Stopwatch.GetElapsedTime(checkedAt)<TimeSpan.FromSeconds(10))return null;
        lastTestPoll=Stopwatch.GetTimestamp();
        EndpointTestStatus.Text="Checking assigned endpoint test…";
        try
        {
            var result=await endpointTestJob.RunAsync(runner.CurrentLeaseId,runner.HasCurrentLease,session.PollEndpointTestAsync,
                session.RequestEndpointProbeAsync,runner.ObserveEndpointAsync,session.ReportEndpointTestAsync,token);
            EndpointTestStatus.Text=result.Outcome switch
            {
                EndpointTestJob.Outcome.Waiting=>"Waiting for an assigned test and verified lease.",
                EndpointTestJob.Outcome.Attempted=>"This test has already been attempted. Review the dashboard.",
                EndpointTestJob.Outcome.NoPermit=>"No measurement permit for this exact lease. No probe started.",
                EndpointTestJob.Outcome.Reported=>$"{result.Recorded} measured stages reported. Confirm final result in the dashboard.",
                EndpointTestJob.Outcome.ReportedFailure=>"Measured failure reported. Later stages remain unverified.",
                EndpointTestJob.Outcome.Refused=>"A report was refused. Review the dashboard; no further probes.",
                _=>"Observation incomplete or lease expired. Unverified stages remain unverified."
            };
            return result;
        }
        catch(OperationCanceledException){EndpointTestStatus.Text="Endpoint test cancelled.";throw;}
        catch(Exception){EndpointTestStatus.Text="Endpoint test unavailable. No unverified results reported.";return new(EndpointTestJob.Outcome.Unverified,0);}
    }

    private async void RunAssignedEndpointTest(object? sender,RoutedEventArgs e)
    {
        if(busy||stopRequested||!runner.Running||!App.EndpointTestMode)return;
        busy=true;
        using var work=new CancellationTokenSource();
        attempt=work;
        Paint(Message.Text??"Managed tunnel.");
        try
        {
            if(!await VerifyAuthorizedTrafficAsync(work.Token,true))await HaltDedicatedTestAsync();
        }
        catch(Exception){try{await HaltDedicatedTestAsync();}catch(Exception){EndpointTestStatus.Text="Could not confirm tunnel stop. Retry disconnect.";}}
        finally{attempt=null;busy=false;}
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(Message.Text??"Managed tunnel.");
    }

    private async Task AutoStartAsync()
    {
        if(busy||stopRequested||ProxyNeedsAttention||!session.HasIdentity||runner.OwnsProcess||reconnect.Wanted)return;
        reconnect.Begin(null);
        Paint("Checking authorized server assignment…");
        await MonitorAsync();
    }

    private async void EnableProxyMode(object? sender,RoutedEventArgs e)
    {
        if(!OperatingSystem.IsWindows()||systemProxy is not {} proxy||!App.SystemProxyCandidateMode||
            busy||stopRequested||!runner.Running||!transportHealth.Recent)return;
        var replace=ReplaceProxyPolicy.IsChecked==true;
        bool skipPassword=SkipBrowserPassword.IsChecked==true;
        proxyWork.BeginChange();
        busy=true;
        using var work=new CancellationTokenSource();
        attempt=work;
        Paint("Verifying the browser proxy before changing Windows settings…");
        SystemProxyEnableOutcome outcome;
        try{outcome=await Task.Run(()=>OperatingSystem.IsWindows()?proxy.EnableAsync(runner,replace,skipPassword,work.Token):Task.FromResult(SystemProxyEnableOutcome.Unsupported));}
        catch(Exception){outcome=SystemProxyEnableOutcome.RecoveryRequired;}
        finally{attempt=null;busy=false;}
        bool monitorDue=proxyWork.EndChange();
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(outcome switch
        {
            SystemProxyEnableOutcome.Enabled when skipPassword=>"System proxy enabled without a local password for this session.",
            SystemProxyEnableOutcome.Enabled=>"System proxy enabled for proxy-aware apps. Browser may ask for the local username mavpn and password.",
            SystemProxyEnableOutcome.ExistingPolicyConflict=>"Existing Windows proxy or automatic settings detected. Explicitly approve replacement or leave them untouched.",
            SystemProxyEnableOutcome.ProxyCheckFailed=>"Browser proxy verification failed. Windows proxy settings were not changed.",
            SystemProxyEnableOutcome.AdapterUnavailable=>"Private HTTP adapter unavailable. Windows proxy settings were not changed.",
            SystemProxyEnableOutcome.RecoveryRequired=>"Proxy settings could not be confirmed. Restore previous settings before retrying.",
            _=>"System proxy unavailable. No unverified connection is reported."
        });
        if(monitorDue&&runner.Running)await MonitorAsync();
    }

    private async void RestoreProxyMode(object? sender,RoutedEventArgs e)
    {
        if(!ProxyHasState||stopRequested||proxyWork.Changing)return;
        proxyWork.RequestRestore();
        RestoreSystemProxy.IsEnabled=false;
        ManagedDeviceSession.Diagnostic(busy?"restore queued":"restore requested");
        await DrainRestoreAsync();
    }

    private async Task DrainRestoreAsync()
    {
        if(!OperatingSystem.IsWindows()||systemProxy is not {} proxy||
            !proxyWork.TakeRestore(busy,stopRequested)||!proxy.PendingRecovery)return;
        proxyWork.BeginChange();
        busy=true;
        Paint("Restoring prior Windows proxy settings…");
        bool restored=false;
        try{restored=await Task.Run(proxy.RestoreAsync);}
        catch(Exception){}
        finally{busy=false;}
        bool monitorDue=proxyWork.EndChange();
        if(restored)SkipBrowserPassword.IsChecked=false;
        ManagedDeviceSession.Diagnostic(restored?"restore verified":"restore refused");
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(restored?"Previous system proxy settings restored.":"Proxy recovery needs attention; settings were not overwritten on conflict.");
        if(monitorDue&&runner.Running)await MonitorAsync();
    }

    private async void CopySystemProxyPassword(object? sender,RoutedEventArgs e)
    {
        if(OperatingSystem.IsWindows()&&systemProxy is {} proxy&&transportHealth.Recent&&
            proxy.Password(runner) is {} password&&Clipboard is {} clipboard)
        {
            await clipboard.SetTextAsync(password);
            Paint("Copied the temporary browser proxy password for username mavpn. Clear the clipboard after entering it.");
        }
    }

    private async void CopyManagedProxyCommand(object? sender,RoutedEventArgs e)
    {
        if(transportHealth.Recent&&runner.ProxyCommand is {} command && Clipboard is {} clipboard)
        {await clipboard.SetTextAsync(command);Paint("Copied the private selected-app command. Do not share it.");}
    }

    private async void CheckIdentity(object? sender, RoutedEventArgs e)
    {
        if (busy || stopRequested || ProxyNeedsAttention || !session.HasIdentity) return;
        busy = true; confirmForget = false;
        using var work=new CancellationTokenSource();attempt=work;
        Paint("Verifying identity…");
        var ok = false;
        try { ok = await session.CheckAsync(work.Token); }
        catch (Exception) { }
        finally { attempt=null;busy = false; }
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(ok ? session.ReadyToConnect ? $"Region {session.AssignedRegion}: authorized lease available." :
            session.AssignedRegion is { } region ? $"Identity verified. Region {region}: awaiting verified provisioning. VPN access unavailable." :
            "Identity verified. VPN access is not yet available." : "Identity unavailable or revoked. No managed tunnel can start.");
    }

    private void UpstreamChanged(object? sender, RoutedEventArgs e)
    {
        if (UpstreamAddress is not null && UseUpstream is not null)
            UpstreamAddress.IsEnabled = !busy && !runner.OwnsProcess && !reconnect.Wanted && UseUpstream.IsChecked == true;
    }

    private async void ConnectTunnel(object? sender, RoutedEventArgs e)
    {
        if (busy || stopRequested || ProxyNeedsAttention || !session.ReadyToConnect || runner.OwnsProcess || reconnect.Wanted) return;
        string? upstream = null;
        if (!OperatingSystem.IsWindows() && UseUpstream.IsChecked == true && !UpstreamProxy.TryParse(UpstreamAddress.Text, out upstream))
        {
            Paint("Enter a valid private LAN IPv4:port for the upstream. No connection attempted.");
            return;
        }
        if(AutoReconnect.IsChecked==true)reconnect.Begin(upstream);
        busy=true;
        using var work=new CancellationTokenSource();
        attempt=work;
        Paint("Requesting a short, verified tunnel lease…");
        string message;
        try
        {
            var lease=await session.AcquireLeaseAsync(work.Token);
            var connected=lease is not null&&(reconnect.Wanted?
                await runner.StartRenewableAsync(lease,work.Token,upstream):
                await runner.StartAsync(lease,work.Token,upstream));
            if(connected&&await VerifyAuthorizedTrafficAsync(work.Token))
            {
                reconnect.Connected();
                message=App.EndpointTestMode?DedicatedTestMessage:ConnectedMessage(lease!.Region);
            }
            else
            {
                string? failure=transportHealth.Failure;
                if(App.EndpointTestMode&&connected)await HaltDedicatedTestAsync();
                else{await AbortManagedTransportAsync();reconnect.RetryLater();}
                message=UnavailableMessage(failure);
            }
        }
        catch(Exception){transportHealth.Clear();try{if(App.EndpointTestMode)await HaltDedicatedTestAsync();else await AbortManagedTransportAsync();}catch(Exception){}reconnect.RetryLater();message=UnavailableMessage();}
        finally{attempt=null;busy=false;}
        if(stopRequested){await StopOwnedAsync();return;}
        if (!runner.Running) SubscriptionPanel.ConnectionFailed();
        Paint(message);
    }

    private string ConnectedMessage(string region) =>
        $"Connected. Region {region}. Selected apps only; "+(reconnect.Wanted?"automatic renewal enabled.":"the node lease expires automatically.");
    private string UnavailableMessage(string? failure=null)
    {
        string reason=failure??transportHealth.Failure??"Managed connection refused or unavailable.";
        return reason+(reconnect.Wanted?" Retrying authorized access; no direct fallback.":" No direct fallback.");
    }

    private Task<bool> VerifyTrafficAsync(CancellationToken token)
        =>transportHealth.VerifyAsync(()=>runner.Running,()=>stopRequested,runner.ObserveHealthAsync,token);

    private const string DedicatedTestMessage="Dedicated test lease active; only owner-authorized measurement is permitted. Review dashboard evidence.";
    private async Task<bool> VerifyAuthorizedTrafficAsync(CancellationToken token,bool manual=false)
        =>await EndpointTestJob.VerifyTrafficAsync(App.EndpointTestMode,VerifyTrafficAsync,t=>CheckEndpointJobAsync(t,manual),token)
            &&runner.Running&&!stopRequested;

    private async Task HaltDedicatedTestAsync()
    {
        reconnect.Stop(); // no automatic reconnect after an attempted test fails
        transportHealth.Clear();
        await AbortManagedTransportAsync();
    }

    private async Task AbortManagedTransportAsync()
    {
        if(OperatingSystem.IsWindows()&&systemProxy is {} proxy&&proxy.PendingRecovery)
        {
            bool paused=false;
            bool alreadyPaused=proxy.Paused;
            try
            {
                if(reconnect.Wanted&&!stopRequested&&!App.EndpointTestMode)
                    paused=await proxy.PauseAsync();
            }
            catch(Exception){paused=false;}
            if(!paused)
            {
                reconnect.Stop();
                try{await Task.Run(proxy.BlockUnexpectedAsync);}catch(Exception){}
            }
            else if(!alreadyPaused)ManagedDeviceSession.Diagnostic("browser forwarding paused");
        }
        transportHealth.Clear();
        await runner.StopAsync();
    }

    private async Task<bool> ResumeBrowserAsync(CancellationToken token)
    {
        if(!OperatingSystem.IsWindows()||systemProxy is not {Paused:true} proxy)return true;
        if(stopRequested||!reconnect.Wanted||proxyWork.RestorePending||!transportHealth.Recent)return false;
        if(await proxy.ResumeAsync(runner,token)&&transportHealth.Recent&&!stopRequested&&runner.Running)
        {
            ManagedDeviceSession.Diagnostic("browser forwarding resumed");
            return true;
        }
        reconnect.Stop();
        await proxy.BlockUnexpectedAsync();
        return false;
    }

    private async Task StopOwnedAsync()
    {
        shutdown.Request();
        proxyWork.TakeRestore(busy,true);
        if(!shutdown.TryBegin(busy))return;
        reconnect.Stop();
        busy=true;
        transportHealth.Clear();
        Paint("Stopping managed tunnel…");
        bool clean=false;
        try
        {
            var proxyClean=true;
            if(OperatingSystem.IsWindows()&&systemProxy is {} proxy&&proxy.PendingRecovery)
            {
                try{proxyClean=await Task.Run(proxy.RestoreAsync);}
                catch(Exception){proxyClean=false;}
            }
            await runner.StopAsync();
            clean=proxyClean&&!runner.OwnsProcess;
        }
        catch(Exception){}
        finally{busy=false;}
        var close=shutdown.Finish(clean);
        if(clean)SkipBrowserPassword.IsChecked=false;
        if(!clean){Paint("Could not confirm tunnel stop or system proxy restoration. Retry disconnect.");return;}
        if(close)
        {
            // Avalonia can cancel the original parent close before its
            // handler runs when a modal child defers closing. Preserve
            // that owner's intent and retry only after owned cleanup.
            var owner=closeOwnerAfterCleanup;
            allowClose=true;await Task.Yield();Close();
            if(owner is {IsVisible:true})Dispatcher.UIThread.Post(()=>{if(owner.IsVisible)owner.Close();});
            return;
        }
        Paint("Managed tunnel stopped.");
    }

    private async void DisconnectTunnel(object? sender, RoutedEventArgs e)
    {
        reconnect.Stop();
        shutdown.Request();
        transportHealth.Clear();
        attempt?.Cancel();
        if(busy){Paint("Stopping managed tunnel…");return;}
        await StopOwnedAsync();
    }

    private async Task HealthTickAsync()
    {
        if(stopRequested||App.EndpointTestMode)return;
        if(!busy&&proxyWork.RestorePending){await DrainRestoreAsync();return;}
        if(!busy&&ProxyNeedsAttention){await MonitorAsync();return;}
        // An authorization call or stalled engine must not leave the UI
        // displaying a stale green state while another operation owns IPC.
        if(StateTitle.Text=="Connected")
        {
            if(!runner.Running||!transportHealth.Recent)Paint("Verifying current tunnel traffic…");
            else UpdateDuration(true);
        }
        if(busy||!runner.Running||!transportHealth.Due)return;
        if(systemProxy is not null&&reconnect.Wanted&&transportHealth.RenewalAtRisk(runner.WindowsLeaseRemaining))
        {
            ManagedDeviceSession.Diagnostic("authorization before routine probe");
            await MonitorAsync();
            return;
        }
        busy=true;
        using var work=new CancellationTokenSource();
        attempt=work;
        string message;
        try
        {
            if(await VerifyTrafficAsync(work.Token)){reconnect.Connected();message=ConnectedMessage(session.AssignedRegion??"assigned");}
            else
            {
                string? failure=transportHealth.Failure;
                await AbortManagedTransportAsync();
                reconnect.RetryLater();
                message=UnavailableMessage(failure);
            }
        }
        catch(Exception){transportHealth.Clear();try{if(App.EndpointTestMode)await HaltDedicatedTestAsync();else await AbortManagedTransportAsync();}catch(Exception){}reconnect.RetryLater();message=UnavailableMessage();}
        finally{attempt=null;busy=false;}
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(message);
        await DrainRestoreAsync();
        if(transportHealth.TakeDeferredMonitor()&&runner.Running)await MonitorAsync();
    }

    private async Task MonitorAsync()
    {
        if(stopRequested)return;
        if(busy)
        {
            proxyWork.MonitorTick();
            transportHealth.DeferMonitor();
            if(!transportHealth.Recent&&StateTitle.Text=="Connected")Paint("Verifying current tunnel traffic…");
            return;
        }
        if(ProxyNeedsAttention)
        {
            if(ProxyRecoveryRequired&&!ProxyForwardingStopUnconfirmed&&!runner.OwnsProcess&&!reconnect.Wanted)return;
            busy=true;
            try{await AbortManagedTransportAsync();}
            catch(Exception){}
            finally{busy=false;}
            if(stopRequested){await StopOwnedAsync();return;}
            Paint(ProxyRecoveryMessage);
            return;
        }
        if(!runner.Running&&!reconnect.Wanted)
        {
            if(runner.OwnsProcess||transportHealth.Duration is not null||!string.IsNullOrEmpty(SocketPath.Text))
            {
                busy=true;
                try{await AbortManagedTransportAsync();}
                catch(Exception){}
                finally{busy=false;}
                if(stopRequested){await StopOwnedAsync();return;}
                Paint("Managed lease expired or tunnel stopped.");
            }
            return;
        }
        if(!runner.Running&&!reconnect.CanAttempt)return;
        busy=true;
        using var work=new CancellationTokenSource();
        attempt=work;
        string message=Message.Text??"Managed tunnel.";
        if(!runner.Running||!transportHealth.Recent||StateTitle.Text!="Connected")
            Paint(runner.Running?"Checking authorized connection health…":message);
        try
        {
            // A lost control-plane connection revokes the local data path.
            // A transient transport failure may retry only an explicit intent.
            using var authorization=CancellationTokenSource.CreateLinkedTokenSource(work.Token);
            if(runner.Running&&!App.EndpointTestMode)authorization.CancelAfter(TimeSpan.FromSeconds(ManagedTransportHealth.AuthorizationBudgetSeconds));
            if(!await session.CheckAsync(authorization.Token))
            {
                await AbortManagedTransportAsync();
                if(!session.LastCheckTransient)reconnect.Stop();
                reconnect.RetryLater();
                message=reconnect.Wanted?UnavailableMessage():"Identity revoked or control plane unavailable. Managed tunnel stopped.";
            }
            else if(reconnect.Wanted&&session.ReadyToConnect)
            {
                work.Token.ThrowIfCancellationRequested();
                var lease=await session.AcquireLeaseAsync(authorization.Token);
                authorization.Token.ThrowIfCancellationRequested();
                if(lease is null)
                {
                    await AbortManagedTransportAsync();
                    reconnect.RetryLater();
                    message=UnavailableMessage();
                }
                else
                {
                    var connected=runner.Running&&await runner.RenewAsync(lease,work.Token);
                    if(!connected)
                    {
                        // No reuse of the previous credential or proxy route.
                        // Use only this newly authenticated lease and the fixed upstream.
                        await AbortManagedTransportAsync();
                        work.Token.ThrowIfCancellationRequested();
                        if(reconnect.Wanted)
                        {
                            connected=await runner.StartRenewableAsync(lease,work.Token,reconnect.Upstream);
                            if(connected)transportHealth.Clear();
                        }
                    }
                    if(connected){message="Lease verified; checking transport.";}
                    else{reconnect.RetryLater();message=UnavailableMessage();}
                }
            }
            else if(!runner.Running)
            {
                await AbortManagedTransportAsync();
                if(session.AssignedRegion is not null && reconnect.Wanted)reconnect.PendingAuthorization();
                else reconnect.RetryLater();
                message=reconnect.Wanted && !session.ReadyToConnect && !session.LastCheckTransient
                    ? session.AssignedRegion is { } assigned
                        ? $"Region {assigned}: waiting for a verified server lease. No VPN traffic is active."
                        : "Waiting for the owner to assign a server. No VPN traffic is active."
                    : UnavailableMessage();
            }
            // Renewal proves only authorization. Traffic verification has
            // an independent monotonic cadence; renewal never resets it.
            if(runner.Running&&!stopRequested)
            {
                if(((!App.EndpointTestMode&&!transportHealth.Due&&transportHealth.Recent)||await VerifyAuthorizedTrafficAsync(work.Token))
                    &&await ResumeBrowserAsync(work.Token))
                {
                    reconnect.Connected();
                    message=App.EndpointTestMode?DedicatedTestMessage:ConnectedMessage(session.AssignedRegion??"assigned");
                }
                else
                {
                    string? failure=transportHealth.Failure;
                    if(App.EndpointTestMode)await HaltDedicatedTestAsync();
                    else{await AbortManagedTransportAsync();reconnect.RetryLater();}
                    message=UnavailableMessage(failure);
                }
            }
        }
        catch(Exception failure)
        {
            ManagedDeviceSession.Diagnostic(failure is OperationCanceledException?"monitor canceled":"monitor failed");
            try{if(App.EndpointTestMode)await HaltDedicatedTestAsync();else await AbortManagedTransportAsync();}catch(Exception){}
            reconnect.RetryLater();
            message=runner.OwnsProcess?"Could not confirm tunnel stop.":UnavailableMessage();
        }
        finally{attempt=null;busy=false;}
        if(stopRequested){await StopOwnedAsync();return;}
        if (!runner.Running) SubscriptionPanel.ConnectionFailed();
        Paint(message);
        await DrainRestoreAsync();
    }

    private async void OnClosing(object? sender,WindowClosingEventArgs e)
    {
        if(allowClose)return;
        if(OperatingSystem.IsWindows()&&systemProxy is not null&&!SystemProxyLifecycle.ExplicitRestoreOnClose(explicitCloseRequested,e.IsProgrammatic,e.CloseReason==WindowCloseReason.WindowClosing))
        {
            timer.Stop();healthTimer.Stop();StopNetworkWatch();
            reconnect.Stop();transportHealth.Clear();attempt?.Cancel();
            // An OS/application shutdown or unknown close origin isn't
            // consent to restore ordinary connectivity. The helper exits on
            // pipe EOF, while the durable record remains for explicit recovery.
            return;
        }
        e.Cancel=true;
        if(e.CloseReason==WindowCloseReason.OwnerWindowClosing&&Owner is Window owner)closeOwnerAfterCleanup=owner;
        timer.Stop();
        healthTimer.Stop();
        StopNetworkWatch();
        reconnect.Stop();
        shutdown.Request(close:true);
        Invitation.Code.Text=null;
        transportHealth.Clear();
        attempt?.Cancel();
        if(busy){Paint("Stopping managed tunnel before closing…");return;}
        await StopOwnedAsync();
    }

    private async void ForgetIdentity(object? sender, RoutedEventArgs e)
    {
        if (busy || stopRequested || ProxyNeedsAttention || reconnect.Wanted) return;
        if (!confirmForget)
        {
            confirmForget = true;
            Paint("Local forget does not revoke the server identity. Ask the owner to revoke it first.");
            return;
        }
        busy = true;
        using var work=new CancellationTokenSource();attempt=work;
        try { await session.ForgetAsync(work.Token); }
        catch (Exception) { }
        finally { attempt=null;busy = false; confirmForget = false; }
        if(stopRequested){await StopOwnedAsync();return;}
        Paint(session.HasIdentity ? "Could not forget local identity." : "Local identity forgotten. Server revocation is separate.");
    }

    private void CloseWindow(object? sender, RoutedEventArgs e) {explicitCloseRequested=true;Close();}
}
