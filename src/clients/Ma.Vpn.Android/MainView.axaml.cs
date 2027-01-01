using Ma.Vpn.Desktop;
using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;

namespace Ma.Vpn.Mobile;

public sealed partial class MainView : UserControl
{
    private readonly AndroidEngine engine;
    private readonly ManagedDeviceSession account;
    private bool managed = true;
    private bool ready;
    private bool confirming;
    private readonly Stopwatch elapsed = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private CancellationTokenSource? session;

    public MainView() : this(new AndroidEngine()) { }

    internal MainView(AndroidEngine engine)
    {
        this.engine = engine;
        string root = Android.App.Application.Context.NoBackupFilesDir?.AbsolutePath ?? throw new IOException();
        account = new ManagedDeviceSession(Path.Combine(root, "managed"));
        InitializeComponent();
        SubscriptionPanel.Account = account;
        SubscriptionPanel.AccountVerified += CheckCustomerStatus;
        Invitation.Submitted += ConnectOrStop;
#if ANDROID_TUNNEL_PILOT
        LoginCheck.Click += CheckTelegram;
#endif
        ShowMode();
        ActionButton.IsEnabled = false;
        Loaded += CheckInstallation;
        timer.Tick += (_, _) => Duration.Text = elapsed.Elapsed.ToString(@"hh\:mm\:ss");
    }

    private async void CheckInstallation(object? sender, RoutedEventArgs args)
    {
        Loaded -= CheckInstallation;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        try { ready = await engine.CheckInstallationAsync(timeout.Token); }
        catch (Exception) { ready = false; }
        ShowMode();
        Message.Text = ready ? Instructions() : "Engine unavailable on this device.";
        Android.Util.Log.Info("MaVpnPilot", ready ? "Engine startup check passed" : "Engine startup check failed");
    }

    private async void CheckCustomerStatus(object? sender, EventArgs args)
    {
        if (session != null || !managed || !account.HasIdentity) return;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        bool verified;
        try { verified = await account.CheckAsync(timeout.Token); }
        catch (Exception) { verified = false; }
        if (!IsLoaded || session != null || !managed || !account.HasIdentity || !ready) return;
        Message.Text = !verified ? "Plan verified. Could not confirm VPN access. Refresh to retry."
            : account.ReadyToConnect ? "Device verified. Ready to connect."
            : account.AssignedRegion == null ? "Device verified. No VPN server assigned yet."
            : "Device verified. Waiting for server authorization.";
    }

#if ANDROID_TUNNEL_PILOT
    private async void CheckTelegram(object? sender, RoutedEventArgs args)
    {
        if (!LoginCheck.IsEnabled || session != null || !account.HasIdentity) return;
        LoginCheck.IsEnabled = false;
        LoginCheck.Content = "Waiting for Telegram…";
        byte[] verifier = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        using CancellationTokenSource timeout = new(TimeSpan.FromMinutes(5));
        try
        {
            string ticket = await TelegramLogin.SignInAsync(verifier, timeout.Token);
            if (string.IsNullOrWhiteSpace(ticket)) throw new InvalidDataException();
            LoginCheck.Content = "Telegram sign-in verified";
            SubscriptionPanel.RefreshProfile();
        }
        catch (OperationCanceledException) { LoginCheck.Content = "Sign-in cancelled · Retry"; }
        catch (Exception) { LoginCheck.Content = "Sign-in failed · Retry"; }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(verifier);
            LoginCheck.IsEnabled = true;
        }
    }
#endif

    private void ToggleTheme(object? sender, RoutedEventArgs args)
    {
        bool dark = ActualThemeVariant == ThemeVariant.Dark;
        Avalonia.Application.Current!.RequestedThemeVariant = dark ? ThemeVariant.Light : ThemeVariant.Dark;
        ThemeButton.Content = dark ? "Dark mode" : "Light mode";
    }

    private void TogglePassword(object? sender, RoutedEventArgs args)
    {
        Secret.RevealPassword = !Secret.RevealPassword;
        Reveal.Content = Secret.RevealPassword ? "Hide password" : "Show password";
    }

    private string Instructions() => !managed ? "Enter your local profile." :
        account.HasIdentity ? "Connect to check your assigned region." : "Enroll with a new invitation for this phone.";

    private void ShowMode()
    {
        bool enrolling = managed && !account.HasIdentity;
        bool idle = session is null;
        Mode.Text = managed ? "Managed account" : "Local profile";
#if ANDROID_TUNNEL_PILOT
        LoginCheck.IsVisible = ready && idle && managed && account.HasIdentity;
        const bool deviceVpn = true;
#else
        const bool deviceVpn = false;
#endif
        AndroidRouting routing = AndroidRouting.Describe(deviceVpn, managed);
        RoutingScope.Text = routing.Label;
        RoutingNotice.Text = routing.Notice;
        KeyPolicy.IsVisible = managed;
        EnrollmentCard.IsVisible = idle && enrolling;
        SubscriptionPanel.ShowAccount(managed && account.HasIdentity);
        Invitation.IsEnabled = idle && ready;
        InputCard.IsVisible = idle && !managed;
        ActionButton.IsVisible = !idle || !enrolling;
        ActionButton.IsEnabled = ready;
        SwitchMode.IsVisible = idle;
        SwitchMode.IsEnabled = ready;
        SwitchMode.Content = managed ? "Use a local profile" : "Use managed account";
        Forget.IsVisible = idle && managed && account.HasIdentity;
        Forget.Content = confirming ? "Confirm removal from this phone" : "Forget this device";
        Assignment.IsVisible = managed && account.HasIdentity;
        Assignment.Text = account.AssignedRegion is string region ? $"Assigned region · {region}" : "Region pending";
    }

    private void Switch(object? sender, RoutedEventArgs args)
    {
        if (session != null) return;
        managed = !managed;
        confirming = false;
        Profile.Text = null;
        Invitation.ClearLogin();
        Message.Text = Instructions();
        ShowMode();
    }

    private async void ForgetDevice(object? sender, RoutedEventArgs args)
    {
        if (session != null || !managed) return;
        if (!confirming)
        {
            confirming = true;
            Message.Text = "Removing this phone locally does not revoke it on the server.";
            ShowMode();
            return;
        }
        confirming = false;
        using var work = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        session = work;
        ShowMode();
        try { await account.ForgetAsync(work.Token); Message.Text = Instructions(); }
        catch (Exception) { Message.Text = "Could not remove the local identity."; }
        finally { Reset(false); }
    }

    private void ShowTelegramWait()
    {
        Title.Text = "Signing in with Telegram";
        Message.Text = "Check the login request and only approve a service you recognize.";
    }

    private async void ConnectOrStop(object? sender, RoutedEventArgs args)
    {
        if (session != null) { Stop(); return; }
        if (!ready) return;
        using var lifetime = new CancellationTokenSource();
        bool telegram = managed && !account.HasIdentity && Invitation.TelegramPending;
        session = lifetime;
        confirming = false;
        ShowMode();
        ActionButton.Content = "Cancel";
        Title.Text = "Connecting";
        Message.Text = "Checking authorization and transport…";
        if (telegram) ShowTelegramWait();
        try
        {
            if (managed) await RunManagedAsync(lifetime.Token);
            else
            {
                string profile = Profile.Text?.Trim() ?? string.Empty;
                Profile.Text = null;
#if ANDROID_TUNNEL_PILOT
                await RunDeviceAsync(profile, lifetime.Token);
#else
                await engine.RunAsync(profile, Connected, lifetime.Token);
#endif
            }
        }
        catch (OperationCanceledException) when (telegram && !account.HasIdentity)
        {
            Message.Text = "Telegram sign-in closed or expired. Try again or use the browser.";
        }
        catch (Exception) when (telegram && !account.HasIdentity)
        {
            Message.Text = "Telegram sign-in failed. Check the app and network or use the browser.";
        }
        catch (Exception) { Message.Text = "Session unavailable. Check your credentials and network."; }
        finally { Reset(lifetime.IsCancellationRequested); }
    }

    internal void Stop()
    {
        if (session == null) return;
        ActionButton.IsEnabled = false;
        session.Cancel();
    }

    private void Connected(ProxyAccess access)
    {
        elapsed.Restart();
        timer.Start();
        Mark.Data = Geometry.Parse("M0,6 L3,3 L6,6 L12,0 L15,3 L6,12 Z");
        Title.Text = "Proxy ready";
        Message.Text = managed ? "Managed proxy verified. Automatic renewal enabled." : "DNS and HTTPS verified at startup.";
        Address.Text = $"127.0.0.1:{access.Port}";
        Secret.Text = access.Password;
        AccessCard.IsVisible = true;
        ActionButton.Content = "Disconnect";
    }

    private void ClearAccess()
    {
        timer.Stop();
        elapsed.Reset();
        Duration.Text = "00:00:00";

        Title.Text = "Not connected";
        Mark.Data = Geometry.Parse("M0,5 H14 V8 H0 Z");
        Secret.Text = Address.Text = string.Empty;
        Secret.RevealPassword = false;
        Reveal.Content = "Show password";
        AccessCard.IsVisible = false;

        ActionButton.Content = "Cancel";
    }

    private void Reset(bool stopped)
    {
        if (stopped || AccessCard.IsVisible) Message.Text = "Session ended.";
        ClearAccess();
        ActionButton.Content = "Connect";
        ActionButton.IsEnabled = true;
        session = null;
        ShowMode();
    }
}
