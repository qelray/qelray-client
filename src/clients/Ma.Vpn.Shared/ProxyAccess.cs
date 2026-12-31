using System.Text.Json;

namespace Ma.Vpn.Desktop;

internal sealed record ProxyAccess(int Port, string Password)
{
    internal static ProxyAccess Parse(JsonElement root, bool managed)
    {
        bool hasFlag = root.TryGetProperty("managed", out JsonElement flag);
        if (root.GetProperty("state").GetString() != "connected" ||
            hasFlag != managed || (hasFlag && flag.ValueKind != JsonValueKind.True) ||
            root.GetProperty("host").GetString() != "127.0.0.1" ||
            root.GetProperty("username").GetString() != "mavpn" ||
            root.GetProperty("lifetime_seconds").GetInt32() != (managed ? 60 : 900) ||
            !root.GetProperty("port").TryGetInt32(out int port) || port is < 1 or > 65535 ||
            root.GetProperty("password").GetString() is not { Length: 43 } secret ||
            !secret.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new InvalidDataException();
        return new ProxyAccess(port, secret);
    }

    public override string ToString() => "Private loopback session";
}
