using Ma.Vpn.Desktop;

namespace Ma.Vpn.Mobile;

public sealed partial class MainView
{
    private async Task RunManagedAsync(CancellationToken token)
    {
        bool enrolling = !account.HasIdentity;
        if (enrolling && !await Invitation.SubmitAsync(account, token))
        {
            Message.Text = "Sign-in not confirmed. Restart sign-in or check your invitation.";
            return;
        }
        if (enrolling) ShowMode();
        Title.Text = "Checking VPN access";
        Message.Text = "Signed in. Checking this device’s assignment…";
        var reconnect = new ManagedReconnectPolicy();
        reconnect.Begin(null);
        while (!token.IsCancellationRequested)
        {
            while (!reconnect.CanAttempt) await Task.Delay(500, token);
            try
            {
                if (!await TryConnectAsync(reconnect, token)) return;
            }
            catch (Exception) when (!token.IsCancellationRequested)
            {
                SubscriptionPanel.ConnectionFailed();
                ClearAccess();
                Message.Text = "Managed connection unavailable. Retrying…";
                reconnect.RetryLater();
            }
        }
    }

    private async Task<bool> TryConnectAsync(ManagedReconnectPolicy reconnect, CancellationToken token)
    {
        if (!await account.CheckAsync(token))
        {
            if (account.LastCheckTransient) throw new IOException();
            SubscriptionPanel.ConnectionFailed();
            Message.Text = "Authorization refused. Check this device with your administrator.";
            return false;
        }
        ShowMode();
        if (!account.ReadyToConnect)
        {
            SubscriptionPanel.ConnectionFailed();
            Message.Text = account.AssignedRegion is null
                ? "Waiting for a VPN server…"
                : $"Waiting for {account.AssignedRegion} to authorize this device…";
            reconnect.PendingAuthorization();
            return true;
        }
#if ANDROID_TUNNEL_PILOT
        MainActivity activity = MainActivity.Current ?? throw new InvalidOperationException();
        try { await activity.PrepareVpnAsync(token); }
        catch (OperationCanceledException) { Message.Text = "VPN permission declined."; return false; }
#endif
        ManagedLease? lease = await account.AcquireLeaseAsync(token);
        if (lease is null || lease.Region != account.AssignedRegion) throw new IOException();
#if ANDROID_TUNNEL_PILOT
        await RunDeviceAsync(lease.Profile, token, new ManagedRun(account, lease));
        return false;
#else
        await engine.RunAsync(lease.Profile, access =>
        {
            reconnect.Connected();
            Connected(access);
        }, token, new ManagedRun(account, lease));
        throw new IOException();
#endif
    }
}
