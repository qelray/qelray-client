using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Ma.Vpn.Mobile;

namespace Ma.Vpn.Desktop;

public sealed partial class App
{
    partial void LoadPlatformResources() => AvaloniaXamlLoader.Load(this);

    partial void StartMobile(ISingleViewApplicationLifetime mobile)
    {
        mobile.MainView = new MainView();
    }
}
