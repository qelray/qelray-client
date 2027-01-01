using Ma.Vpn.Mobile;
using Xunit;

public sealed class AndroidRoutingTests
{
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void DisclosesScopeAndDurationBeforeConnection(bool vpn, bool managed)
    {
        AndroidRouting display = AndroidRouting.Describe(vpn, managed);
        Assert.Equal(vpn ? "Device VPN" : "App proxy", display.Label);
        Assert.Equal(vpn, display.Notice.Contains("Qelray itself is excluded"));
        Assert.Equal(vpn, display.Notice.Contains("no kill switch"));
        Assert.Equal(!vpn, display.Notice.Contains("Only apps you configure"));
        Assert.Equal(!managed, display.Notice.Contains("15 minutes"));
        Assert.Equal(managed, display.Notice.Contains("ongoing authorization"));
    }
}
