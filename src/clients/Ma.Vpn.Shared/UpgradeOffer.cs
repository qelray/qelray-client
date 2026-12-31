namespace Ma.Vpn.Desktop;

internal sealed class UpgradeOffer(Plan plan)
{
    public string Name => plan.Name;
    public bool Recommended => plan.Recommended;
    public string? Summary => plan.Summary?.Trim();
    public bool HasSummary => !string.IsNullOrWhiteSpace(Summary);
    public string Benefits => WithSpeed(plan, $"{plan.Devices} {(plan.Devices == 1 ? "device" : "devices")}");
    public string Allowance => $"{Size(plan.Bytes)} per month";
    public string AccessibleName => string.Join(". ", new[]
    {
        Name, Recommended ? "Recommended" : null, Summary, Benefits, Allowance
    }.Where(value => !string.IsNullOrWhiteSpace(value)));

    internal static string WithSpeed(Plan plan, string devices)
    {
        string? speed = plan.MaxBps is > 0 and long max ? $"Up to {Rate(max)}" : null;
        if (plan.FastBytes is > 0 and long fast && fast < plan.Bytes &&
            plan.ReducedBps is > 0 and long reduced && (plan.MaxBps == null || reduced < plan.MaxBps))
        {
            string after = $"Up to {Rate(reduced)} after {Size(fast)}";
            return speed == null ? $"{devices} · {after}" : $"{speed} · {devices}\n{after}";
        }
        if (plan.ReducedBps != null || (plan.FastBytes != null && plan.FastBytes != plan.Bytes)) return devices;
        return speed == null ? devices : $"{speed} · {devices}";
    }

    private static string Rate(long bps) => $"{bps / 1_000_000m:0.######} Mbps";

    internal static string Size(long bytes) => bytes switch
    {
        >= 1_000_000_000 => $"{bytes / 1_000_000_000m:0.##} GB",
        >= 1_000_000 => $"{bytes / 1_000_000m:0.##} MB",
        >= 1_000 => $"{bytes / 1_000m:0.##} KB",
        _ => $"{bytes} B"
    };
}
