using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;

namespace Ma.Vpn.Desktop;

public sealed partial class App : Avalonia.Application
{
    public override void Initialize()
    {
        RequestedThemeVariant = ThemeVariant.Dark;
        Styles.Add(new FluentTheme());
        LoadPlatformResources();
    }

    partial void LoadPlatformResources();

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            StartDesktop(desktop);
        else if (ApplicationLifetime is ISingleViewApplicationLifetime mobile)
            StartMobile(mobile);
        base.OnFrameworkInitializationCompleted();
    }

    partial void StartDesktop(IClassicDesktopStyleApplicationLifetime desktop);
    partial void StartMobile(ISingleViewApplicationLifetime mobile);
}
