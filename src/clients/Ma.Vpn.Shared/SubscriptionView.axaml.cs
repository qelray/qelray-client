using RadioButton = Avalonia.Controls.RadioButton;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Automation;
using static Ma.Vpn.Desktop.UpgradeOffer;

namespace Ma.Vpn.Desktop;

public sealed partial class SubscriptionView : UserControl
{
    internal event EventHandler? AccountVerified;
    internal ManagedDeviceSession? Account { private get; set; }
    private CancellationTokenSource? active;
    private const long FailureRefreshIntervalMs = 60_000;
    private const double InlineRefreshMinWidth = 320;
    private long? lastFailure;
    private bool requested;
    private bool exhaustedShown;
    private bool refreshQueued;
    private Plan? selected;
    private string manageLabel = "Manage plan";

    public SubscriptionView()
    {
        InitializeComponent();
        Header.SizeChanged += (_, args) => RefreshLabel.IsVisible = args.NewSize.Width >= InlineRefreshMinWidth;
        Loaded += (_, _) => EnsureLoaded();
        DetachedFromVisualTree += (_, _) => Clear();
    }

    internal void ShowAccount(bool visible)
    {
        IsVisible = visible;
        if (visible) EnsureLoaded();
        else if (requested) Clear();
    }

    private void EnsureLoaded()
    {
        if (IsLoaded && IsVisible && !requested) Load("view");
    }

    private void Clear()
    {
        CancellationTokenSource? previous = active;
        active = null;
        requested = refreshQueued = false;
        lastFailure = null;
        exhaustedShown = false;
        previous?.Cancel();
        ResetView();
    }

    private void ResetView()
    {
        PaintProfile(null);
        Title.Text = null;
        Available.Text = Usage.Text = Devices.Text = ResetDate.Text = Notice.Text = null;
        Meter.Value = 0;
        Allowance.IsVisible = Notice.IsVisible = Actions.IsVisible = Details.IsVisible = false;
        Options.Children.Clear();
        selected = null;
        SetStatus(null);
    }

    internal void ConnectionFailed()
    {
        if (!IsLoaded || !IsVisible || Account is not { HasIdentity: true }) return;
        // A single connect can retry every five seconds while awaiting assignment.
        long now = Environment.TickCount64;
        if (lastFailure is long last && now - last < FailureRefreshIntervalMs) return;
        lastFailure = now;
        if (active != null) refreshQueued = true;
        else Load("view");
    }

    internal void RefreshProfile()
    {
        if (active != null) refreshQueued = true;
        else Load("view");
    }

    private void Refresh(object? sender, RoutedEventArgs args) => Load("view");

    private void Submit(object? sender, RoutedEventArgs args)
    {
        if (sender == Change && Change.IsVisible && Change.IsEnabled && selected != null) Load("change", selected.Id);
        else if (sender == Cancel) Load("cancel");
        else if (sender == Withdraw) Load("withdraw");
    }

    private async void Load(string action, Guid plan = default)
    {
        if (active != null || !IsLoaded || !IsVisible || Account is not { HasIdentity: true } account) return;
        using var work = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        active = work;
        requested = true;
        Reload.IsEnabled = Actions.IsEnabled = false;
        SetStatus(action == "view" ? "Checking your plan…" : "Confirming request status…");
        try
        {
            Subscription? data = await account.SubscriptionAsync(action, plan, work.Token);
            if (active != work) return;
            work.Token.ThrowIfCancellationRequested();
            if (!account.HasIdentity) { Clear(); return; }
            if (data?.Plans == null) throw new InvalidDataException();
            if (action == "view") PaintProfile(data.Profile);
            Paint(data);
            if (action == "view") AccountVerified?.Invoke(this, EventArgs.Empty);
        }
        catch (Exception)
        {
            if (active != work) return;
            ResetView();
            Title.Text = "Plan unavailable";
            SetStatus(action == "view" ? "Refresh to check your allowance and requests."
                : "Request status unknown. Refresh before trying again.");
        }
        finally { Finish(work); }
    }

    private void Finish(CancellationTokenSource work)
    {
        if (active != work) return;
        active = null;
        Reload.IsEnabled = Actions.IsEnabled = true;
        if (!refreshQueued) return;
        refreshQueued = false;
        Load("view");
    }

    private void SetStatus(string? message)
    {
        Status.Text = message;
        Status.IsVisible = message != null;
    }

    private void PaintProfile(AccountProfile? profile)
    {
        IDisposable? previous = Avatar.Source as IDisposable;
        Avatar.Source = null;
        AutomationProperties.SetName(Avatar, string.Empty);
        previous?.Dispose();
        ProfileRow.IsVisible = profile != null;
        ProfileHandle.Text = profile?.Username is { Length: > 0 } handle ? "@" + handle
            : profile?.Name ?? "MONTHLY PLAN";
        AutomationProperties.SetName(ProfileRow, profile?.Name ?? string.Empty);
        Initial.Text = profile?.Name is { Length: > 0 } name
            ? System.Globalization.StringInfo.GetNextTextElement(name).ToUpperInvariant() : null;
        if (profile?.Photo is not { Length: > 0 and <= 24576 } bytes) return;
        try
        {
            using MemoryStream stream = new(bytes, writable: false);
            Avatar.Source = Avalonia.Media.Imaging.Bitmap.DecodeToWidth(stream, 96);
            AutomationProperties.SetName(Avatar, "Telegram profile photo");
            Initial.Text = null;
        }
        catch (Exception) { Avatar.Source = null; }
    }

    private void Paint(Subscription data)
    {
        Title.Text = data.Current?.Name ?? "No active plan";
        Allowance.IsVisible = data.Current != null;
        SubscriptionUsage? usage = SubscriptionUsage.Read(data, DateTimeOffset.UtcNow);
        string? limit = data.Current is Plan plan ? ShowAllowance(plan, data, usage) : null;
        bool pending = data.Pending != null;
        // Earlier servers can list upgrades without enabling paid requests.
        Plan[] plans = data.PaidPlansEnabled ? data.Plans : [];
        bool offers = plans.Length > 0;
        Notice.Text = limit;
        Notice.IsVisible = Notice.Text != null;
        SetStatus(data.Pending is Pending request
            ? $"{PendingMessage(request, plans)}. Awaiting owner review. Your access hasn’t changed."
            : offers ? null : "No upgrades available right now.");
        bool canCancel = data.Current != null && !data.AutomaticFree;
        Actions.IsVisible = pending || offers || canCancel;
        Withdraw.IsVisible = pending;
        Manage.IsVisible = !pending && (offers || canCancel);
        Cancel.IsVisible = !pending && canCancel;
        Change.IsVisible = !pending && offers;
        bool moreDevices = data.Current is Plan current && data.ActiveDevices >= current.Devices &&
            plans.Any(p => p.Devices > current.Devices);
        manageLabel = !offers ? "Manage plan" : moreDevices && limit == null
            ? "Compare device limits" : "Compare upgrades";
        PopulateOptions(pending ? [] : plans);
        bool exhausted = usage is { Available: 0, Held: 0 };
        bool reveal = exhausted && offers && !pending && !exhaustedShown;
        exhaustedShown = exhausted && (exhaustedShown || reveal);
        ShowDetails(!pending && Actions.IsVisible && (Details.IsVisible || reveal));
    }

    private static string PendingMessage(Pending request, Plan[] plans) => request.Action switch
    {
        "cancel" => "Cancellation requested",
        "change" when plans.FirstOrDefault(p => p.Id == request.PlanId) is Plan plan =>
            $"Upgrade to {plan.Name} requested",
        _ => "Plan change requested"
    };

    private string? ShowAllowance(Plan plan, Subscription data, SubscriptionUsage? usage)
    {
        int cap = plan.Devices;
        Devices.Text = WithSpeed(plan, data.ActiveDevices is >= 0
            ? $"Devices {data.ActiveDevices} of {cap}" : $"Device limit · {cap}");
        ResetDate.IsVisible = data.ResetsAt != null;
        ResetDate.Text = data.ResetsAt is DateTimeOffset end ? $"Resets {end.UtcDateTime:d MMM yyyy, HH:mm} UTC" : null;
        Meter.IsVisible = usage != null;
        Meter.Value = usage == null ? 0 : (double)usage.Available / plan.Bytes;
        if (usage == null)
        {
            Available.Text = plan.Bytes > 0 ? $"{Size(plan.Bytes)} per month" : null;
            Usage.Text = "Usage unavailable";
            return null;
        }

        Available.Text = $"{Size(usage.Available)} available of {Size(plan.Bytes)}";
        Usage.Text = DescribeUsage(usage);
        return UsageNotice(usage.Committed, plan.Bytes, usage.Available);
    }

    private static string DescribeUsage(SubscriptionUsage usage)
    {
        string holds = $"Temporary holds  {Size(usage.Held)}";
        if (usage.Breakdown is not UsageBreakdown detail)
            return $"{Size(usage.Committed)} deducted · {Size(usage.Held)} held";

        return $"Measured usage  {Size(detail.Measured)}\n{holds}\n" +
            $"Interrupted sessions  −{Size(detail.Interrupted)}\nCredit  +{Size(detail.Credited)}";
    }

    private static string? UsageNotice(long committed, long cap, long remaining)
    {
        if (committed == cap) return "100% deducted this month.";
        int percent = (int)(committed * 100m / cap);
        string? milestone = percent >= 80 ? $"{percent}% deducted" : null;
        if (remaining == 0)
        {
            const string held = "The rest is temporarily held.";
            return milestone == null ? held : $"{milestone}. {held}";
        }
        if (percent >= 95) return $"{milestone}. Almost out of monthly data.";
        return milestone == null ? null : $"{milestone}. {Size(remaining)} available.";
    }

    private void PopulateOptions(Plan[] plans)
    {
        Plan? previous = selected;
        selected = null;
        Change.IsEnabled = false;
        Options.Children.Clear();
        foreach (Plan plan in plans)
        {
            var offer = new UpgradeOffer(plan);
            var choice = new RadioButton { Content = offer };
            AutomationProperties.SetName(choice, offer.AccessibleName);
            choice.IsCheckedChanged += (_, _) =>
            {
                if (choice.IsChecked != true) return;
                selected = plan;
                Change.IsEnabled = true;
            };
            Options.Children.Add(choice);
            choice.IsChecked = previous == plan;
        }
    }

    private void ToggleOptions(object? sender, RoutedEventArgs args) => ShowDetails(!Details.IsVisible);

    private void ShowDetails(bool show)
    {
        Details.IsVisible = show;
        ManageText.Text = show ? "Hide options" : manageLabel;
    }
}
