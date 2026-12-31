#if ANDROID_TUNNEL_PILOT
using Android.Runtime;
using Ma.Vpn.Desktop;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using ParcelFileDescriptor = Android.OS.ParcelFileDescriptor;
using System.Text;
using Process = Java.Lang.Process;

[assembly: UsesPermission("android.permission.FOREGROUND_SERVICE")]
[assembly: UsesPermission("android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED")]

namespace Ma.Vpn.Mobile;

public sealed partial class MainActivity
{
    internal static MainActivity? Current { get; private set; }
    private TaskCompletionSource<bool>? consent;
    private const int RequestVpn = 4721;

    internal async Task PrepareVpnAsync(CancellationToken token)
    {
        using Intent? request = VpnService.Prepare(this);
        if (request == null) return;
        if (consent != null) throw new InvalidOperationException();
        consent = new(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            StartActivityForResult(request, RequestVpn);
            if (!await consent.Task.WaitAsync(token)) throw new OperationCanceledException();
        }
        finally { consent = null; }
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        if (requestCode == RequestVpn) consent?.TrySetResult(resultCode == Result.Ok);
        else base.OnActivityResult(requestCode, resultCode, data);
    }
}

[Service(Exported = false, Permission = "android.permission.BIND_VPN_SERVICE",
    ForegroundServiceType = ForegroundService.TypeSystemExempted)]
[IntentFilter(["android.net.VpnService"])]
[MetaData("android.net.VpnService.SUPPORTS_ALWAYS_ON", Value = "false")]
public sealed class DeviceVpn : VpnService
{
    private static TaskCompletionSource<DeviceVpn>? pending;
    private readonly CancellationTokenSource revoked = new();
    internal CancellationToken Revoked => revoked.Token;
    private ParcelFileDescriptor? tun;

    internal static async Task<DeviceVpn> OpenAsync(MainActivity activity, CancellationToken token)
    {
        if (pending != null || Prepare(activity) != null) throw new InvalidOperationException();
        pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var intent = new Intent(activity, typeof(DeviceVpn));
        try
        {
            activity.StartForegroundService(intent);
            return await pending.Task.WaitAsync(TimeSpan.FromSeconds(8), token);
        }
        catch { activity.StopService(intent); throw; }
        finally { pending = null; }
    }

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        try
        {
            ShowNotification();
            if (pending == null || tun != null) throw new InvalidOperationException();
            using var builder = new Builder(this);
            builder.SetSession("Qelray pilot");
            builder.SetMtu(1400);
            builder.AddDisallowedApplication(PackageName!);
            builder.AddAddress("198.18.0.1", 30);
            builder.AddAddress("fd00:abcd::1", 126);
            builder.AddDnsServer("1.1.1.1");
            builder.AddRoute("0.0.0.0", 0);
            builder.AddRoute("::", 0);
            tun = builder.Establish() ?? throw new IOException();
            pending.SetResult(this);
        }
        catch (Exception)
        {
            pending?.TrySetException(new IOException());
            StopSelf();
        }
        return StartCommandResult.NotSticky;
    }

    private void ShowNotification()
    {
        const string channel = "vpn";
        using var settings = new NotificationChannel(channel, "Device VPN", NotificationImportance.Low);
        GetSystemService(NotificationService).JavaCast<NotificationManager>()!.CreateNotificationChannel(settings);
        using var notice = new Notification.Builder(this, channel);
        notice.SetSmallIcon(ApplicationInfo!.Icon);
        notice.SetContentTitle("Qelray VPN pilot");
        notice.SetOngoing(true);
        StartForeground(72, notice.Build());
    }

    internal void SendDescriptor(string path)
    {
        using var socket = new LocalSocket();
        using var address = new LocalSocketAddress(path, LocalSocketAddress.Namespace.Filesystem);
        socket.Connect(address);
        socket.SetFileDescriptorsForSend([tun?.FileDescriptor ?? throw new IOException()]);
        socket.OutputStream!.WriteByte(1);
        socket.Close();
    }

    public override void OnRevoke()
    {
        revoked.Cancel();
        base.OnRevoke();
    }

    // Android may keep the service bound after StopSelf until the TUN is closed.
    private void ReleaseTunnel() => Interlocked.Exchange(ref tun, null)?.Close();

    internal void EndSession()
    {
        try { ReleaseTunnel(); }
        finally { StopSelf(); }
    }

    public override void OnDestroy()
    {
        revoked.Cancel();
        ReleaseTunnel();
        base.OnDestroy();
    }
}

public sealed partial class MainView
{
    private async Task ForwardManagedAsync(DeviceVpn vpn, ManagedRun run, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                await AndroidEngine.ForwardAsync(new TunnelRun(run.Lease.Profile, vpn, run), () =>
                {
                    elapsed.Restart();
                    timer.Start();
                    Title.Text = "Device VPN pilot";
                    Message.Text = "Tunnel DNS verified. Qelray excluded.";
                }, token);
            }
            catch (Exception) when (!token.IsCancellationRequested) { }
            token.ThrowIfCancellationRequested();
            Title.Text = "Reconnecting";
            timer.Stop();
            elapsed.Reset();
            Duration.Text = "00:00:00";
            Message.Text = "Forwarding paused. VPN interface held while waiting for a new lease.";
            ManagedLease renewed = await WaitForLeaseAsync(run, token);
            run = new ManagedRun(run.Account, renewed);
        }
    }

    private static Task<ManagedLease> WaitForLeaseAsync(ManagedRun previous, CancellationToken token)
    {
        async Task<ManagedLease?> PollAsync(CancellationToken attempt)
        {
            if (!await previous.Account.CheckAsync(attempt))
            {
                if (previous.Account.LastCheckTransient) throw new IOException();
                throw new UnauthorizedAccessException();
            }
            if (previous.Account.AssignedRegion != previous.Lease.Region)
                throw new UnauthorizedAccessException();
            if (!previous.Account.ReadyToConnect) return null;
            return await previous.Account.AcquireLeaseAsync(attempt);
        }

        return AndroidLeaseRetry.WaitAsync(previous.Lease, PollAsync, token);
    }

    private async Task RunDeviceAsync(string profile, CancellationToken token, ManagedRun? run = null)
    {
        if (profile.Any(char.IsControl) || !profile.StartsWith("vless://", StringComparison.Ordinal))
            throw new InvalidDataException();
        MainActivity activity = MainActivity.Current ?? throw new InvalidOperationException();
        if (run == null) await activity.PrepareVpnAsync(token);
        token.ThrowIfCancellationRequested();
        DeviceVpn vpn = await DeviceVpn.OpenAsync(activity, token);
        using var active = CancellationTokenSource.CreateLinkedTokenSource(token, vpn.Revoked);
        try
        {
            ActionButton.Content = "Disconnect";
            if (run is not null)
            {
                await ForwardManagedAsync(vpn, run, active.Token);
                return;
            }
            await AndroidEngine.ForwardAsync(new TunnelRun(profile, vpn, null), () =>
            {
                Title.Text = "Device VPN pilot";
                Message.Text = "Tunnel DNS verified. Qelray excluded.";
            }, active.Token);
        }
        catch (Exception) when (!active.IsCancellationRequested) { }
        finally
        {
            if (!active.IsCancellationRequested)
            {
                Title.Text = "VPN stopped forwarding";
                Message.Text = "VPN interface held. Disconnect to restore normal routing.";
                try { await Task.Delay(Timeout.Infinite, active.Token); }
                catch (OperationCanceledException) { }
            }
            vpn.EndSession();
        }
    }
}

internal sealed class TunnelRun(string profile, DeviceVpn vpn, ManagedRun? managed)
{
    internal string Profile { get; } = profile;
    internal DeviceVpn Vpn { get; } = vpn;
    internal ManagedRun? Managed { get; } = managed;

    internal string[] Arguments(string path)
    {
        if (Managed == null) return [path];
        int ms = (int)Managed.Lease.ValidFor.TotalMilliseconds;
        if (ms is < 1000 or > 60000 || Managed.Lease.LeaseId == Guid.Empty) throw new IOException();
        return [path, ms.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Managed.Lease.DeadlineMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture)];
    }
}

internal sealed partial class AndroidEngine
{
    internal static async Task ForwardAsync(TunnelRun run, Action ready, CancellationToken token)
    {
        string path = Path.Combine(run.Vpn.CacheDir!.AbsolutePath, Guid.NewGuid().ToString("N"));
        using Process child = StartBinary("libmavpntun.so", run.Arguments(path));
        using var startup = CancellationTokenSource.CreateLinkedTokenSource(token);
        startup.CancelAfter(TimeSpan.FromSeconds(30));
        using CancellationTokenRegistration stop = startup.Token.Register(() => Kill(child));
        try
        {
            using var reader = new StreamReader(child.InputStream ?? throw new IOException());
            await Task.Run(() => Attach(child, reader, path, run), startup.Token);
            if (!child.IsAlive || run.Managed?.Lease.ValidFor <= TimeSpan.Zero) throw new IOException();
            startup.CancelAfter(Timeout.Infinite);
            startup.Token.ThrowIfCancellationRequested();
            ready();
            if (run.Managed == null) await Task.Run(() => child.WaitFor());
            else await MaintainAsync(child, reader, run.Managed, token);
        }
        finally { Kill(child); File.Delete(path); }
    }

    private static void Attach(Process child, StreamReader reader, string path, TunnelRun run)
    {
        Stream input = child.OutputStream ?? throw new IOException();
        byte[] frame = Encoding.UTF8.GetBytes(run.Profile + "\n");
        try { input.Write(frame); input.Flush(); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(frame); }
        if (reader.ReadLine() != "waiting") throw new IOException();
        run.Vpn.SendDescriptor(path);
        if (reader.ReadLine() != "ready") throw new IOException();
    }
}
#endif
