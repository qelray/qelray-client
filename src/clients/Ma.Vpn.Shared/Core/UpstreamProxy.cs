using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Ma.Vpn.Desktop;

// Only explicit, canonical IPv4:port on the private LAN or loopback.
// Do not discover OS proxy settings or accept URI credentials.
internal static class UpstreamProxy
{
    internal static bool TryParse(string? value, out string? result)
    {
        result = null;
        if (value is null or {Length: > 21}) return false;
        var parts = value.Split(':');
        if(parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) ||
           ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != parts[0] ||
           !ushort.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
           port == 0 || port.ToString(CultureInfo.InvariantCulture) != parts[1]) return false;
        var bytes = ip.GetAddressBytes();
        if (!(bytes[0] is 10 or 127 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
              bytes[0] == 192 && bytes[1] == 168)) return false;
        result = value;
        return true;
    }
}
