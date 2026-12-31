using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using Avalonia.Interactivity;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;

namespace Ma.Vpn.Desktop;

public partial class MainWindow : Window
{
    private readonly CliSession cli = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(8) };
    private CancellationTokenSource? probe;
    private ManagedDeviceWindow? managedWindow;
    private Task? managedDialog;
    private bool busy, closing, allowClose, external;
    private bool ready;

    public MainWindow()
    {
        InitializeComponent();
        ready = cli.Verified();
        timer.Tick += async (_, _) => await RefreshAsync();
        Opened += async (_, _) =>
        {
            await RefreshAsync();
            timer.Start();
            if (Action.IsEnabled) Action.Focus(); else Managed.Focus();
        };
        Closing += OnClosing;
        KeyDown += (_, args) =>
        {
            if (args.Key == Key.Q && args.KeyModifiers == KeyModifiers.Control)
            {
                args.Handled = true;
                Close();
            }
        };
    }

    private void Render(string status, string hint, bool error = false)
    {
        bool connected = status == "Connected";
        bool saved = cli.HasProfile;
        var light = Application.Current?.RequestedThemeVariant == ThemeVariant.Light;
        var mint = Brush.Parse(light ? "#126C53" : "#8BE9C5");
        var muted = Brush.Parse(light ? "#526179" : "#AAB7CD");
        ThemeToggle.Content = light ? "Dark mode" : "Light mode";
        Title = "Qelray — " + status;
        Status.Text = status;
        Hint.Text = hint;
        Hint.Foreground = error ? Brush.Parse(light ? "#A52B4C" : "#FFB3AC") : muted;
        Shield.Foreground = Mark.Foreground = connected ? mint : Hint.Foreground;
        Disc.Fill = Brush.Parse(connected ? (light ? "#D9EFE4" : "#1B3C30") : (light ? "#E9EDF7" : "#242F45"));
        Mark.Width = connected ? 21 : 17;
        Mark.Height = connected ? 16 : 4;
        Mark.Data = Geometry.Parse(connected ? "M0,8 L3,5 L8,10 L18,0 L21,3 L8,16 Z" : "M0,0 H18 V4 H0 Z");
        ProfileName.Text = saved ? "Local profile" : "No profile";
        ProfileDetails.Text = saved ? "VLESS · REALITY · Vision" : "Import a VLESS link to begin";
        ProfileDot.Fill = saved ? mint : muted;
        Action.Content = cli.OwnsProcess ? "Disconnect" : external ? "Check status" : "Connect";
        Action.IsEnabled = ready && !busy && (saved || cli.OwnsProcess || external);
        Import.IsEnabled = ready && !busy && !cli.OwnsProcess && !external;
        Managed.IsEnabled = cli.SupportsManaged && !busy && !cli.OwnsProcess && !external;
        if (!cli.SupportsManaged) { Managed.Content = "Managed mode unavailable"; ManagedDescription.Text = "This platform pilot supports private local profiles only. Managed accounts require native platform qualification."; }
        CopyProxy.IsVisible = OperatingSystem.IsWindows() && connected && cli.ProxyCommand != null;
        CopyProxy.IsEnabled = CopyProxy.IsVisible && !busy;
    }

    private void Idle() => Render("Disconnected", cli.HasProfile
        ? "Ready to connect your selected apps." : cli.SupportsManaged ? "Open managed home or import a local profile." : "Import a private hybrid VLESS profile.");

    private async Task RefreshAsync()
    {
        if (busy || closing || probe != null) return;
        if (!ready) { Render("Unavailable", "The bundled client is missing or has changed.", true); return; }
        if (cli.Exited)
        {
            await cli.StopAsync();
            Render("Disconnected", "The client stopped. Connect again to retry.", true);
            return;
        }
        if (!cli.OwnsProcess && !cli.HasSocket)
        {
            if (external || Status.Text == "Checking") IdleAfterExternal();
            return;
        }
        using var check = new CancellationTokenSource();
        probe = check;
        try
        {
            bool alive = await cli.CheckAsync(check.Token);
            if (check.IsCancellationRequested) return;
            external = !cli.OwnsProcess && alive;
            if (alive) Render("Connected", external ? "Managed by the command line." : "Tunnel check passed. Selected apps can connect.");
            else if (cli.OwnsProcess) Render("Check failed", "No tunnel response. Retrying automatically.", true);
            else Render("Disconnected", "No active tunnel confirmed. Check any CLI session.", true);
        }
        catch (Exception) { Render("Check failed", "Unable to verify the local client.", true); }
        finally { probe = null; }
    }

    private void IdleAfterExternal()
    {
        external = false;
        Idle();
    }

    private async void Toggle(object? sender, RoutedEventArgs args)
    {
        if (busy || closing) return;
        if (external) { await RefreshAsync(); return; }
        busy = true;
        probe?.Cancel();
        try
        {
            if (cli.OwnsProcess)
            {
                Render("Disconnecting", "Stopping the local session…");
                await cli.StopAsync();
                busy = false;
                Idle();
                return;
            }
            Render("Connecting", "Checking the tunnel and DNS…");
            cli.Connect();
            for (int i = 0; i < (OperatingSystem.IsWindows() ? 520 : 120) && !closing && !cli.Exited && !cli.HasSocket; i++)
                await Task.Delay(100);
            if (closing) return;
            busy = false;
            if (cli.Exited || !cli.HasSocket)
            {
                await cli.StopAsync();
                Render("Connection failed", "Check the profile and network, then try again.", true);
            }
            else
            {
                Render("Connecting", "Verifying the connection…");
                await RefreshAsync();
            }
        }
        catch (Exception)
        {
            busy = false;
            Render("Client error", "Could not control the local client. Please retry.", true);
        }
        finally { busy = false; }
    }

    private async void BeginImport(object? sender, RoutedEventArgs args)
    {
        if (busy || cli.OwnsProcess || external) return;
        busy = true;
        try { await new ImportWindow(cli).ShowDialog(this); }
        finally { busy = false; Idle(); }
        if (Action.IsEnabled) Action.Focus();
    }

    private async void BeginManaged(object? sender, RoutedEventArgs args) => await ShowManagedAsync();

    private async Task ShowManagedAsync()
    {
        if (!cli.SupportsManaged || busy || closing || cli.OwnsProcess || external) return;
        busy = true;
        try
        {
            managedWindow=new ManagedDeviceWindow();
            managedDialog=managedWindow.ShowDialog(this);
            await managedDialog;
        }
        finally { managedWindow=null;managedDialog=null;busy=false;if(!closing)Idle(); }
    }

    private async void CopyProxyCommand(object? sender, RoutedEventArgs args)
    {
        if (cli.ProxyCommand is { } command && Clipboard is { } clipboard)
        {
            await clipboard.SetTextAsync(command);
            Hint.Text = "Copied the private proxy command. Do not share it.";
        }
    }

    private void ToggleTheme(object? sender, RoutedEventArgs args)
    {
        if (Application.Current is { } app)
            app.RequestedThemeVariant = app.RequestedThemeVariant == ThemeVariant.Light ? ThemeVariant.Dark : ThemeVariant.Light;
        Render(Status.Text ?? "Disconnected", Hint.Text ?? "", Status.Text is "Check failed" or "Connection failed" or "Client error" or "Unavailable");
    }

    private async void OnClosing(object? sender, WindowClosingEventArgs args)
    {
        if (allowClose) return;
        args.Cancel = true;
        if (closing) return;
        closing = true;
        timer.Stop();
        probe?.Cancel();
        await Task.Yield();
        try
        {
            // Parent application exit must request the managed child's
            // coordinated close and wait for its owned cleanup. A cleanup
            // refusal leaves the dialog open for explicit retry.
            if(managedWindow is {} child&&managedDialog is {} dialog)
            {
                child.Close();
                await dialog;
            }
            await cli.StopAsync();
        }
        catch (Exception)
        {
            closing = false;
            Render("Client error", "Could not stop the session. Please retry.", true);
            return;
        }
        allowClose = true;
        Close();
    }
}
