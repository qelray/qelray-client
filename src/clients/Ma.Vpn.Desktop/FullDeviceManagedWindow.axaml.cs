using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using System.Runtime.Versioning;

namespace Ma.Vpn.Desktop;

// Explicit private mode; never dispatch to the ordinary selected-app runner.
// A live signed service, independent health and explicit recovery remain
// separate from broker authorization; no lease ACK paints Connected.
[SupportedOSPlatform("windows")]
internal partial class FullDeviceManagedWindow : Window
{
    private readonly ManagedDeviceSession identity=new();
    private readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(3)};
    private WindowsFullDeviceServiceHandle? service;
    private ManagedFullDeviceAuthorization? authorization;
    private static readonly TimeSpan PollWait=TimeSpan.FromSeconds(25);
    private static readonly TimeSpan StopWait=TimeSpan.FromSeconds(12);
    private bool checking,stopping,terminalRequested,closing,closed,allowClose;

    public FullDeviceManagedWindow()
    {
        InitializeComponent();
        timer.Tick+=async (_,_)=>await PollAsync();
        Closing+=ClosingWindow;
        Closed+=(_,_)=>{closed=true;closing=true;timer.Stop();service?.Dispose();service=null;};
        if(!identity.HasIdentity)
        {
            StatusDetail.Text="A managed device must be enrolled before the owner starts the private service.";
            RequestAccess.IsEnabled=false;
        }
    }

    private void Paint(string title,string detail,string? region=null)
    {
        StatusTitle.Text=title;
        StatusDetail.Text=detail;
        Region.Text=region is null?"Region: Unassigned":"Region: "+region;
        RefreshButtons();
    }

    private void RefreshButtons()
    {
        if(closed)return;
        RequestAccess.IsEnabled=!checking&&!stopping&&!closing&&authorization is null&&identity.HasIdentity;
        // An in-flight status/lease check must not disable explicit stop.
        // Keep retry enabled after a denied or inconclusive stop.
        StopAccess.IsEnabled=authorization is not null&&!stopping;
    }

    private async void RequestConnection(object? sender,RoutedEventArgs e)
    {
        if(checking||stopping||closing||authorization is not null||!identity.HasIdentity)return;
        checking=true;
        Paint("Verifying service","Checking the independently pinned installed service identity.");
        try
        {
            var discovered=await Task.Run(WindowsFullDeviceServiceHandle.TryOpen);
            if(closing)
            {
                // Discovery is read-only. The window may close before it
                // finishes, so a late verified handle must never authorize.
                discovered?.Dispose();return;
            }
            service=discovered;
            if(service is null)
            {
                Paint("Service not verified","A reviewed signed private service must be installed and running. No connection requested and no fallback attempted.");
                return;
            }
            authorization=service.CreateAuthorization(identity);
            terminalRequested=false;
            Paint("Requesting authorization","Waiting for signed broker authorization. Connection is not confirmed.");
            timer.Start();
        }
        catch(Exception)
        {
            service?.Dispose();service=null;authorization=null;
            if(!closing)Paint("Service unavailable","Verified service identity was unavailable. No fallback attempted.");
        }
        finally{checking=false;RefreshButtons();}
        if(!closing&&authorization is not null)await PollAsync();
    }

    private async Task PollAsync()
    {
        if(checking||stopping||terminalRequested||closing||authorization is not {} active)return;
        checking=true;
        RefreshButtons();
        using var deadline=new CancellationTokenSource(PollWait);
        try
        {
            // SCM identity checks, DPAPI and file persistence are
            // synchronous. Never run them on the Avalonia dispatcher.
            var token=deadline.Token;
            var poll=Task.Run(()=>active.PollAsync(token),CancellationToken.None);
            var result=await poll.WaitAsync(token);
            if(terminalRequested||stopping||closing||!ReferenceEquals(authorization,active))return;
            switch(result.Authorization)
            {
                case ManagedFullDeviceAuthorization.State.AwaitingAssignment:
                case ManagedFullDeviceAuthorization.State.AwaitingLease:
                    Paint("Waiting for authorization","Owner assignment or independent server authorization is pending.",result.Region);break;
                case ManagedFullDeviceAuthorization.State.LeaseAccepted:
                    Paint("Lease accepted","Traffic is not independently verified. Connection is not confirmed.",result.Region);break;
                case ManagedFullDeviceAuthorization.State.AwaitingRenewal:
                    Paint("Waiting for renewal","The service enforces the original lease deadline; this message does not extend it.",result.Region);break;
                case ManagedFullDeviceAuthorization.State.Stopped:
                    FinishStop();break;
                default:
                    terminalRequested=true;timer.Stop();Paint("Stop unconfirmed","The service may still retain network protection. Retry stop or use owner recovery.");break;
            }
        }
        catch(Exception)
        {
            // A blocked worker or late response cannot restore this
            // authorization session. Request terminal stop and retain
            // the verified handle until stop itself is confirmed.
            if(!terminalRequested&&!stopping&&!closing&&ReferenceEquals(authorization,active))
                await StopAsync();
        }
        finally{checking=false;RefreshButtons();}
    }

    private void FinishStop()
    {
        terminalRequested=true;timer.Stop();authorization=null;service?.Dispose();service=null;
        Paint("Service stopped","Durable protection is not released by stopping the service. Separate owner recovery is required.");
        if(closing)
        {
            allowClose=true;
            // Do not re-enter an outstanding Closing event if cleanup
            // completed synchronously. Finish closing on the dispatcher.
            Dispatcher.UIThread.Post(()=>{if(!closed)Close();});
        }
    }

    private async Task StopAsync()
    {
        if(stopping)return;
        if(authorization is not {} active)return;
        terminalRequested=true;stopping=true;timer.Stop();Paint("Stopping service","Waiting for confirmed service stop. Network recovery is independent.");
        using var deadline=new CancellationTokenSource(StopWait);
        try
        {
            // StopAsync immediately fences the coordinator, but may be
            // queued behind a blocked status/lease poll. Bound the UI
            // wait as well as the coordinator wait. Inconclusive results
            // retain the same handle for a verified retry.
            var token=deadline.Token;
            var stop=Task.Run(()=>active.StopAsync(token),CancellationToken.None);
            var result=await stop.WaitAsync(token);
            if(result.Authorization==ManagedFullDeviceAuthorization.State.Stopped){FinishStop();return;}
            Paint("Stop unconfirmed","Service stop is not confirmed. Retry or use the authorized owner recovery path.");
        }
        catch(Exception){Paint("Stop unconfirmed","Service stop is not confirmed. Retry or use authorized owner recovery.");}
        finally{stopping=false;RefreshButtons();}
    }

    private async void StopConnection(object? sender,RoutedEventArgs e)=>await StopAsync();
    private async void ClosingWindow(object? sender,WindowClosingEventArgs e)
    {
        if(allowClose)return;
        closing=true;timer.Stop();
        // A pending read-only discovery has not issued a lease request;
        // allow closure and disregard its late result. Once authorized,
        // refuse closure until a verified service stop.
        if(authorization is null)return;
        e.Cancel=true;
        await StopAsync();
    }
}
