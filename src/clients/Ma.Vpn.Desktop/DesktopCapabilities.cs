using System.Runtime.InteropServices;

namespace Ma.Vpn.Desktop;

internal enum DesktopStartupMode
{
    Unavailable,
    LocalProfiles,
    Managed,
    FullDeviceCandidate
}

internal readonly record struct DesktopCapabilities(bool LocalProfiles, bool Managed, bool WindowsServices)
{
    internal static DesktopCapabilities Current => For(
        OperatingSystem.IsWindows() ? OSPlatform.Windows : OperatingSystem.IsLinux() ? OSPlatform.Linux :
        OperatingSystem.IsMacOS() ? OSPlatform.OSX : default,
        RuntimeInformation.ProcessArchitecture);

    internal static DesktopCapabilities For(OSPlatform platform, Architecture architecture)
    {
        if (platform == OSPlatform.Windows && architecture == Architecture.X64)
            return new(LocalProfiles: true, Managed: true, WindowsServices: true);
        if (platform == OSPlatform.Linux && architecture == Architecture.X64)
            return new(LocalProfiles: true, Managed: true, WindowsServices: false);

        bool localProfiles = platform == OSPlatform.Windows && architecture is Architecture.Arm64 or Architecture.X86
            || platform == OSPlatform.Linux && architecture == Architecture.Arm64
            || platform == OSPlatform.OSX && architecture is Architecture.X64 or Architecture.Arm64;
        return new(localProfiles, Managed: false, WindowsServices: false);
    }

    internal DesktopStartupMode GetStartupMode(bool fullDeviceCandidate, bool localProfiles)
    {
        if (fullDeviceCandidate)
            return WindowsServices ? DesktopStartupMode.FullDeviceCandidate : DesktopStartupMode.Unavailable;
        if (!LocalProfiles)
            return DesktopStartupMode.Unavailable;
        return localProfiles || !Managed ? DesktopStartupMode.LocalProfiles : DesktopStartupMode.Managed;
    }
}
