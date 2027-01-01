namespace Ma.Vpn.Mobile;

internal sealed record AndroidRouting(string Label, string Notice)
{
    internal static AndroidRouting Describe(bool deviceVpn, bool managed)
    {
        string duration = managed
            ? "Managed sessions require ongoing authorization."
            : "Local sessions last up to 15 minutes.";
        return deviceVpn
            ? new("Device VPN", "This experimental VPN routes other apps’ traffic through the VPN server. " +
                "Qelray itself is excluded. There is no kill switch on app exit. " + duration)
            : new("App proxy", "Only apps you configure to use this proxy send traffic through it. " +
                "Other traffic uses your normal connection. " + duration);
    }
}
