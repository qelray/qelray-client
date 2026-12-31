using Android.App;
using Android.Content.PM;
using Android.OS;
using Android.Views;
using Avalonia;
using Avalonia.Android;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;

namespace Ma.Vpn.Mobile;

[Activity(Label = "Qelray", MainLauncher = true, Exported = true,
    LaunchMode = LaunchMode.SingleTask, WindowSoftInputMode = SoftInput.AdjustResize,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.UiMode)]
[IntentFilter([Android.Content.Intent.ActionView], Categories = [Android.Content.Intent.CategoryDefault, Android.Content.Intent.CategoryBrowsable],
    DataScheme = "https", DataHost = TelegramLogin.Host, DataPath = "/tglogin", AutoVerify = true)]
public sealed partial class MainActivity : AvaloniaMainActivity<Ma.Vpn.Desktop.App>
{
    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder) =>
        base.CustomizeAppBuilder(builder).WithInterFont();

    protected override void OnCreate(Bundle? state)
    {
        Window?.AddFlags(WindowManagerFlags.Secure);
        base.OnCreate(state);
#if ANDROID_TUNNEL_PILOT
        Current = this;
#endif
    }

    protected override void OnNewIntent(Android.Content.Intent? intent)
    {
        base.OnNewIntent(intent);
        TelegramLogin.Accept(intent);
    }

    protected override void OnResume()
    {
        base.OnResume();
        TelegramLogin.ReturnedToApp();
    }

    protected override void OnDestroy()
    {
        if (Avalonia.Application.Current?.ApplicationLifetime is ISingleViewApplicationLifetime { MainView: MainView view })
            view.Stop();
#if ANDROID_TUNNEL_PILOT
        if (Current == this) Current = null;
        consent?.TrySetCanceled();
#endif
        base.OnDestroy();
    }
}
