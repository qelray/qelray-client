using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Media;

namespace Ma.Vpn.Desktop;

public sealed partial class App
{
    private const int UnsupportedOptionExitCode = 64;

    internal static bool EndpointTestMode {get;private set;}
    internal static bool FullDeviceCandidateMode {get;private set;}
    internal static bool SystemProxyCandidateMode {get;private set;}
    internal static bool ResumeOwnedProxy {get;private set;}
    private static bool LocalProfilesMode {get;set;}
    [STAThread]
    public static int Main(string[] args)
    {
        EndpointTestMode = args is ["--endpoint-test"];
        FullDeviceCandidateMode = args is ["--full-device"];
        ResumeOwnedProxy = args is ["--resume-system-proxy"];
        SystemProxyCandidateMode = ResumeOwnedProxy || args is ["--system-proxy"];
        LocalProfilesMode = args is ["--local-profiles"];

        DesktopCapabilities capabilities = DesktopCapabilities.Current;
        if ((SystemProxyCandidateMode || FullDeviceCandidateMode) && !capabilities.WindowsServices
            || EndpointTestMode && !capabilities.Managed)
            return UnsupportedOptionExitCode;

        if (args is ["--verify-engine"])
            return capabilities.LocalProfiles && new CliSession().Verified() ? 0 : 1;
        if (args is ["--prepare-update" or "--stage-update" or "--quarantine-update", ..])
            return UnsupportedOptionExitCode;

        return AppBuilder.Configure<App>()
            .UsePlatformDetect().WithInterFont().StartWithClassicDesktopLifetime(args);
    }

    internal static Window CreateStartupWindow(bool fullDeviceCandidate, bool localProfiles) =>
        DesktopCapabilities.Current.GetStartupMode(fullDeviceCandidate, localProfiles) switch
        {
            DesktopStartupMode.FullDeviceCandidate when OperatingSystem.IsWindows() => new FullDeviceManagedWindow(),
            DesktopStartupMode.Managed => new ManagedDeviceWindow(standalone: true),
            DesktopStartupMode.LocalProfiles => new MainWindow(),
            _ => CreateUnavailableWindow()
        };

    private static Window CreateUnavailableWindow() => new()
    {
        Title = "Qelray",
        Width = 420,
        SizeToContent = SizeToContent.Height,
        Content = new TextBlock
        {
            Text = "VPN connections are unavailable on this operating system or processor.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(24)
        }
    };

    partial void StartDesktop(IClassicDesktopStyleApplicationLifetime desktop) =>
        desktop.MainWindow = CreateStartupWindow(FullDeviceCandidateMode, LocalProfilesMode);
}
