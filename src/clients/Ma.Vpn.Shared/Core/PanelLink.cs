using System.Net;
using System.Text;

namespace Ma.Vpn.Desktop;

// Convert only equivalent panel spellings. The CLI remains responsible for
// validating the complete profile and atomically replacing the stored copy.
internal static class PanelLink
{
    public static string? Prepare(string? input, out string link)
    {
        link = "";
        if (input is null || input.Length > 4096 || Encoding.UTF8.GetByteCount(input) > 4096)
            return "Paste one VLESS link up to 4096 bytes.";
        var raw = input.Trim();
        if (!raw.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) ||
            raw.IndexOfAny(['\r', '\n', '\0']) >= 0)
            return "Copy one vless:// client link, not a subscription URL.";

        int fragment = raw.IndexOf('#');
        var body = fragment < 0 ? raw : raw[..fragment];
        int query = body.IndexOf('?');
        if (query < 0 || !Uri.TryCreate(body[..query], UriKind.Absolute, out var address))
            return "Check the client link, server address and port.";
        if (address.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6))
            return "This pilot needs a numeric server IP, not a hostname.";

        var fields = new List<string>();
        bool chrome = false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in body[(query + 1)..].Split('&'))
        {
            int equals = field.IndexOf('=');
            if (equals < 1) return "Malformed profile option. Copy the client link again.";
            var key = WebUtility.UrlDecode(field[..equals]);
            var value = WebUtility.UrlDecode(field[(equals + 1)..]);
            if (!seen.Add(key)) return "Duplicate profile option. Check the client export.";
            switch (key)
            {
                case "spx":
                    if (value is not ("" or "/")) return "Custom SpiderX paths are unsupported.";
                    continue;
                case "type" when value == "raw":
                    fields.Add("type=tcp");
                    continue;
                case "type" when value != "tcp":
                    return "Only TCP transport is supported.";
                case "flow" when value != "xtls-rprx-vision":
                    return "Select xtls-rprx-vision for this client in 3x-ui.";
                case "fp" when value == "chrome":
                    chrome = true;
                    fields.Add(field);
                    break;
                case "support-x25519mlkem768":
                    if (value != "true") return "Unsupported hybrid key exchange setting.";
                    fields.Add(field);
                    break;
                case "type" or "flow" or "security" or "sni" or "pbk" or "sid" or "fp"
                    or "packetEncoding" or "encryption":
                    fields.Add(field);
                    break;
                default:
                    return "Unsupported link option. Check the 3x-ui export.";
            }
        }
        if (seen.Contains("support-x25519mlkem768") && !chrome)
            return "Hybrid key exchange requires an explicit Chrome fingerprint.";
        if (!seen.Contains("flow")) return "Missing flow. Select xtls-rprx-vision in 3x-ui.";
        link = body[..(query + 1)] + string.Join('&', fields) + raw[body.Length..];
        return null;
    }
}
