using System.Runtime.InteropServices;
using Ma.Vpn.Desktop;
using Xunit;

public sealed class DesktopCapabilityTests
{
    [Theory]
    [InlineData("WINDOWS", Architecture.X64)]
    [InlineData("LINUX", Architecture.X64)]
    public void ManagedPlatformsDefaultToManagedAndCanOpenLocalProfiles(string platform, Architecture architecture)
    {
        DesktopCapabilities capabilities = DesktopCapabilities.For(OSPlatform.Create(platform), architecture);

        Assert.True(capabilities.Managed);
        Assert.Equal(DesktopStartupMode.Managed, capabilities.GetStartupMode(false, false));
        Assert.Equal(DesktopStartupMode.LocalProfiles, capabilities.GetStartupMode(false, true));
        DesktopStartupMode expected = platform == "WINDOWS"
            ? DesktopStartupMode.FullDeviceCandidate : DesktopStartupMode.Unavailable;
        Assert.Equal(expected, capabilities.GetStartupMode(true, false));
    }

    [Theory]
    [InlineData("WINDOWS", Architecture.X86)]
    [InlineData("WINDOWS", Architecture.Arm64)]
    [InlineData("LINUX", Architecture.Arm64)]
    [InlineData("OSX", Architecture.X64)]
    [InlineData("OSX", Architecture.Arm64)]
    public void PinnedLocalPlatformsNeverEnterManagedMode(string platform, Architecture architecture)
    {
        DesktopCapabilities capabilities = DesktopCapabilities.For(OSPlatform.Create(platform), architecture);

        Assert.True(capabilities.LocalProfiles);
        Assert.False(capabilities.Managed);
        Assert.False(capabilities.WindowsServices);
        Assert.Equal(DesktopStartupMode.LocalProfiles, capabilities.GetStartupMode(false, false));
        Assert.Equal(DesktopStartupMode.Unavailable, capabilities.GetStartupMode(true, false));
    }

    [Theory]
    [InlineData("OSX", Architecture.X86)]
    [InlineData("FREEBSD", Architecture.X64)]
    [InlineData("LINUX", Architecture.X86)]
    [InlineData("WINDOWS", Architecture.Arm)]
    public void UnsupportedPlatformsNeverSelectAnEngineWindow(string platform, Architecture architecture)
    {
        DesktopCapabilities capabilities = DesktopCapabilities.For(OSPlatform.Create(platform), architecture);

        Assert.Equal(default, capabilities);
        Assert.Equal(DesktopStartupMode.Unavailable, capabilities.GetStartupMode(false, false));
        Assert.Equal(DesktopStartupMode.Unavailable, capabilities.GetStartupMode(false, true));
        Assert.Equal(DesktopStartupMode.Unavailable, capabilities.GetStartupMode(true, false));
    }

    [Fact]
    public void EnginePinsAreDistinctAndUnsupportedTargetsFailClosed()
    {
        string[] supported = ["linux-x64", "linux-arm64", "osx-x64", "osx-arm64", "win-x64", "win-arm64", "win-x86"];
        string?[] hashes = supported.Select(EnginePins.For).ToArray();
        Assert.All(hashes, hash => Assert.Matches("^[a-f0-9]{64}$", hash));
        Assert.Equal(supported.Length, hashes.Distinct().Count());
        Assert.Null(EnginePins.For("osx-x86"));
        Assert.Null(EnginePins.For("linux-x86"));
        Assert.Null(EnginePins.For("unknown"));
    }
}
