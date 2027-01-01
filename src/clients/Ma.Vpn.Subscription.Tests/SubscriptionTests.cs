using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.Markup.Xaml.Styling;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Ma.Vpn.Desktop;
using Xunit;

public sealed class SubscriptionTests
{
    private readonly Plan current = new(Guid.NewGuid(), "Free", 1_000_000_000, 1, MaxBps: 5_000_000);
    private readonly Plan upgrade = new(Guid.NewGuid(), "Plus", 150_000_000_000, 3,
        "More room for video and multiple devices", 50_000_000, true);
    private readonly Responses server = new();
    private SubscriptionView view = null!;

    [Fact]
    public void AccountLifecycle()
    {
        AppBuilder.Configure<App>().UseSkia().WithInterFont()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false }).SetupWithoutStarting();
        using var client = new HttpClient(server);
        DirectoryInfo root = Directory.CreateTempSubdirectory();
        var account = new ManagedDeviceSession(root.FullName, client);
        view = new SubscriptionView { Account = account };
        Window window = CreateWindow();
        try
        {
            window.Show();
            PumpUntil(() => view.IsLoaded);
            Assert.Empty(server.Actions);
            CreateIdentity(root.FullName);
            CheckEnrollment();
            CheckLayout(window);
            CheckResponsiveHeader(window);
            CheckPaidPlansDisabled();
            CheckRequests(window);
            CheckThresholds(window);
            CheckLimits(window);
            CheckBreakdown(window);
            CheckLegacy();
            CheckReload(window);
        }
        finally
        {
            window.Close();
            root.Delete(true);
        }
    }

    private Window CreateWindow()
    {
        var root = new Uri("avares://Ma.Vpn.Desktop/");
        const string brand = "Qelray";
        var heading = new TextBlock { Text = brand, FontSize = 16, FontWeight = Avalonia.Media.FontWeight.Bold,
            Margin = new Thickness(14, 8) };
        var content = new StackPanel { Children = { heading, view } };
        var window = new Window { Title = brand, Content = content, Width = 270, SizeToContent = SizeToContent.Height };
        window.Resources.MergedDictionaries.Add(new ResourceInclude(root) { Source = new Uri(root, "ClientPalette.axaml") });
        window.Styles.Add(new StyleInclude(root) { Source = new Uri(root, "ClientStyles.axaml") });
        return window;
    }

    private void CheckLayout(Window window)
    {
        foreach (ThemeVariant theme in new[] { ThemeVariant.Dark, ThemeVariant.Light })
        {
            window.RequestedThemeVariant = theme;
            CheckFrame(window, "compact");
            Click("Manage");
            CheckFrame(window, "expanded");
            string[] lines = Get<StackPanel>("Options").GetVisualDescendants().OfType<TextBlock>()
                .Where(t => t.IsEffectivelyVisible).Select(t => t.Text!).ToArray();
            Assert.Equal(["Core", "Everyday browsing on your phone and laptop", "Up to 20 Mbps · 2 devices", "50 GB per month",
                "Plus", "Recommended", upgrade.Summary!, "Up to 50 Mbps · 3 devices", "150 GB per month",
                "Max", "Extra data for frequent use", "Up to 100 Mbps · 5 devices", "500 GB per month"], lines);
            Assert.False(Get<Button>("Change").IsEnabled);
            Click("Manage");
        }
    }

    private void CheckResponsiveHeader(Window window)
    {
        Button refresh = Get<Button>("Reload");
        TextBlock label = Get<TextBlock>("RefreshLabel");
        Assert.Equal("Refresh subscription", Avalonia.Automation.AutomationProperties.GetName(refresh));
        foreach (Avalonia.Media.FlowDirection direction in Enum.GetValues<Avalonia.Media.FlowDirection>())
        {
            view.FlowDirection = direction;
            window.Width = 480;
            PumpUntil(() => view.Bounds.Width == 480 && label.IsVisible);
            double wide = refresh.Bounds.Width;

            window.Width = 270;
            PumpUntil(() => view.Bounds.Width == 270 && !label.IsVisible && refresh.Bounds.Width < wide);
            Assert.True(refresh.Bounds.Width >= 44);
            Assert.True(refresh.Bounds.Height >= 44);
        }
        view.FlowDirection = Avalonia.Media.FlowDirection.LeftToRight;
    }

    private void CheckFrame(Window window, string state)
    {
        window.UpdateLayout();
        PumpUntil(() => window.ClientSize.Height == ((StackPanel)window.Content!).DesiredSize.Height);
        Assert.Equal(window.RequestedThemeVariant, view.ActualThemeVariant);
        Assert.Equal(270, view.Bounds.Width);
        Assert.InRange(view.Bounds.Height, 150, state == "compact" ? 260 : 650);
        foreach (TextBlock text in view.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible))
        {
            Point origin = text.TranslatePoint(default, view)!.Value;
            Assert.InRange(origin.X, 0, view.Bounds.Width);
            Assert.InRange(origin.X + text.Bounds.Width, 0, view.Bounds.Width);
        }
        foreach (Button button in view.GetVisualDescendants().OfType<Button>().Where(b => b.IsEffectivelyVisible))
            Assert.True(button.Bounds.Height >= 44, button.Name);
        AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
        Dispatcher.UIThread.RunJobs();
        using Avalonia.Media.Imaging.WriteableBitmap? frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        using (Avalonia.Platform.ILockedFramebuffer pixels = frame.Lock())
        {
            int blue = System.Runtime.InteropServices.Marshal.ReadByte(pixels.Address, 4 * pixels.RowBytes + 16);
            Assert.Equal(window.RequestedThemeVariant == ThemeVariant.Light, blue > 127);
        }
        if (Environment.GetEnvironmentVariable("MAVPN_SUBSCRIPTION_FRAMES") is string folder)
            frame.Save(Path.Combine(folder, $"{state}-{view.ActualThemeVariant}.png"));
    }

    private static void CreateIdentity(string directory)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string path = Path.Combine(directory, "identity.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            Origin = ManagedDeviceSession.CustomerOrigin + "/", DeviceId = Guid.NewGuid(),
            PrivateKey = Convert.ToBase64String(key.ExportPkcs8PrivateKey()).TrimEnd('=').Replace('+','-').Replace('/','_'),
            Counter = 0
        }));
        if (OperatingSystem.IsLinux()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private Subscription Snapshot => new(current, [
        new Plan(Guid.NewGuid(), "Core", 50_000_000_000, 2, "Everyday browsing on your phone and laptop", 20_000_000), upgrade,
        new Plan(Guid.NewGuid(), "Max", 500_000_000_000, 5, "Extra data for frequent use", 100_000_000)], null, 200_000_000, 300_000_000,
        new DateTimeOffset(DateTime.UtcNow.Year,DateTime.UtcNow.Month,1,0,0,0,TimeSpan.Zero).AddMonths(1), 1, true,
        PaidPlansEnabled: true);

    private void CheckPaidPlansDisabled()
    {
        Click("Manage");
        RadioButton choice = Assert.IsType<RadioButton>(Get<StackPanel>("Options").Children[1]);
        choice.IsChecked = true;
        Assert.True(Get<Button>("Change").IsEnabled);
        server.Data = Snapshot with { PaidPlansEnabled = false, CommittedBytes = current.Bytes, ReservedBytes = 0 };
        Click("Reload");
        Assert.Equal("Free", Text("Title"));
        Assert.StartsWith("100%", Text("Notice"));
        Assert.Empty(Get<StackPanel>("Options").Children);
        Assert.False(Get<StackPanel>("Actions").IsVisible);
        Assert.False(Get<Button>("Change").IsEnabled);
        int requests = server.Actions.Count;
        Get<Button>("Change").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(requests, server.Actions.Count);
        server.Data = Snapshot;
        Click("Reload");
        Assert.False(Get<Button>("Change").IsEnabled);
    }

    private void CheckEnrollment()
    {
        server.Data = Snapshot with { Profile = new AccountProfile("Sample", "sample_user", [1,2,3]) };
        view.ShowAccount(true);
        WaitForReload();
        view.ShowAccount(true);
        Assert.Equal(["view"], server.Actions);
        Assert.Equal("@sample_user", Text("ProfileHandle"));
        Assert.True(Get<Border>("ProfileRow").IsVisible);
        Assert.Equal("S", Text("Initial"));
        Assert.Null(Get<Image>("Avatar").Source);
        server.Data = Snapshot;
        Assert.Equal("500 MB available of 1 GB", Text("Available"));
        Assert.Equal("200 MB deducted · 300 MB held", Text("Usage"));
        Assert.Contains("1 of 1", Text("Devices"));
        Assert.EndsWith("UTC", Text("ResetDate"));
        Assert.Equal("Compare device limits", Text("ManageText"));
        Assert.False(Get<StackPanel>("Details").IsVisible);
        Assert.InRange(Get<Button>("Manage").Bounds.Width, 1, 270);
    }

    private void CheckRequests(Window window)
    {
        Click("Manage");
        Assert.False(Get<Button>("Change").IsEnabled);
        Assert.False(Get<Button>("Cancel").IsVisible);
        Assert.Equal(3,Get<StackPanel>("Options").Children.Count);
        Assert.IsType<RadioButton>(Get<StackPanel>("Options").Children[1]).IsChecked = true;
        CheckFrame(window, "selected");
        server.Data = Snapshot with { Pending = new Pending("change", upgrade.Id) };
        Click("Change");
        Assert.Equal("change", server.Actions.Last());
        Assert.Equal(upgrade.Id, server.PlanId);
        Assert.Contains("Plus", Text("Status"));
        Assert.False(Get<Button>("Manage").IsVisible);
        Assert.Equal("Free", Text("Title"));
        server.Data = Snapshot with { Current = upgrade, AutomaticFree = false, Plans = [] };
        Click("Withdraw");
        Assert.Equal("withdraw", server.Actions.Last());
        Assert.False(Get<Button>("Withdraw").IsVisible);
        Click("Manage");
        Assert.True(Get<Button>("Cancel").IsVisible);
        server.Data = Snapshot with { Current = upgrade, AutomaticFree = false, Pending = new Pending("cancel", null) };
        Click("Cancel");
        Assert.Contains("Cancellation requested", Text("Status"));
        server.Data = null;
        Click("Withdraw");
        Assert.Contains("status unknown", Text("Status"));
        Assert.False(Get<StackPanel>("Actions").IsVisible);
    }

    private void CheckThresholds(Window window)
    {
        foreach (ThemeVariant theme in new[] { ThemeVariant.Dark, ThemeVariant.Light })
        {
            window.RequestedThemeVariant = theme;
            CheckCommitted(799_999_999, null);
            CheckCommitted(800_000_000, "80%");
            CheckFrame(window, "warning80");
            CheckCommitted(949_999_999, "94%");
            CheckCommitted(950_000_000, "95%");
            CheckFrame(window, "warning95");
            CheckCommitted(current.Bytes, "100%");
            CheckFrame(window, "exhausted");
            Click("Manage");
            Click("Reload");
            Assert.False(Get<StackPanel>("Details").IsVisible);
        }
    }

    private void CheckCommitted(long bytes, string? expected)
    {
        server.Data = Snapshot with { CommittedBytes = bytes, ReservedBytes = 0 };
        Click("Reload");
        Assert.Equal(expected != null, Get<TextBlock>("Notice").IsVisible);
        if (expected != null) Assert.StartsWith(expected, Text("Notice"));
        Assert.Equal(bytes == current.Bytes,Get<StackPanel>("Details").IsVisible);
        Assert.False(Get<Button>("Change").IsEnabled);
    }

    private void CheckBreakdown(Window window)
    {
        server.Data = Snapshot with { InterruptionBytes = 250_000_000, CreditedBytes = 100_000_000 };
        Click("Reload");
        Assert.Equal("500 MB available of 1 GB", Text("Available"));
        Assert.Equal(0.5, Get<ProgressBar>("Meter").Value);
        Assert.Equal("Measured usage  50 MB\nTemporary holds  300 MB\nInterrupted sessions  −250 MB\nCredit  +100 MB",
            Text("Usage"));
        CheckFrame(window, "interruption");

        server.Data = server.Data with { CommittedBytes = current.Bytes, ReservedBytes = 0 };
        Click("Reload");
        Assert.StartsWith("100% deducted", Text("Notice"));
        Assert.True(Get<StackPanel>("Details").IsVisible);
        CheckFrame(window, "interruption-exhausted");
        Click("Manage");

        server.Data = Snapshot with { CommittedBytes = current.Bytes, ReservedBytes = 0,
            InterruptionBytes = 1, CreditedBytes = 2 };
        Click("Reload");
        Assert.Equal("Usage unavailable", Text("Usage"));
        Assert.False(Get<ProgressBar>("Meter").IsVisible);
        Assert.False(Get<TextBlock>("Notice").IsVisible);
        Assert.False(Get<StackPanel>("Details").IsVisible);
    }

    [Theory]
    [InlineData(null, 0L)]
    [InlineData(0L, null)]
    [InlineData(-1L, 0L)]
    [InlineData(1L, -1L)]
    [InlineData(1L, 2L)]
    [InlineData(200_000_001L, 0L)]
    [InlineData(long.MaxValue, 1L)]
    public void RejectsInvalidBreakdown(long? interrupted, long? credited)
    {
        Subscription data = Snapshot with { InterruptionBytes = interrupted, CreditedBytes = credited };
        Assert.Null(SubscriptionUsage.Read(data, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void FullCreditDoesNotOverflowOrIncreaseAvailableBytes()
    {
        Subscription data = Snapshot with { InterruptionBytes = long.MaxValue, CreditedBytes = long.MaxValue };
        SubscriptionUsage? usage = SubscriptionUsage.Read(data, DateTimeOffset.UtcNow);
        Assert.Equal(200_000_000, usage?.Breakdown?.Measured);
        Assert.Equal(500_000_000, usage?.Available);
    }

    [Fact]
    public void LegacyWireResponseDoesNotImplyMeasuredUsage()
    {
        const string json = """
            {"current":{"bytes":1000},"plans":[],"committedBytes":200,"reservedBytes":300,
             "resetsAt":"2030-01-01T00:00:00Z"}
            """;
        Subscription data = JsonSerializer.Deserialize<Subscription>(json, JsonSerializerOptions.Web)!;
        Assert.False(data.PaidPlansEnabled);
        SubscriptionUsage? usage = SubscriptionUsage.Read(data, DateTimeOffset.UnixEpoch);
        Assert.Equal(500, usage?.Available);
        Assert.Null(usage?.Breakdown);
        Assert.Null(SubscriptionUsage.Read(data with { ResetsAt = null }, DateTimeOffset.UnixEpoch));
    }

    private void CheckLegacy()
    {
        Plan legacy = current with { MaxBps = null, Bytes = 10_000_000_000, FastBytes = current.Bytes, ReducedBps = 1_000_000 };
        server.Data = Snapshot with { Current = legacy, Plans = [new Plan(upgrade.Id, "Other", upgrade.Bytes, 1)] };
        Click("Reload");
        Assert.Contains("Up to 1 Mbps after 1 GB", Text("Devices"));
        Assert.Equal("Compare upgrades", Text("ManageText"));
        Click("Manage");
        RadioButton option = Assert.IsType<RadioButton>(Assert.Single(Get<StackPanel>("Options").Children));
        Assert.Equal("Other. 1 device. 150 GB per month", Avalonia.Automation.AutomationProperties.GetName(option));
        Click("Manage");
    }

    private void CheckLimits(Window window)
    {
        server.Data = Snapshot with { CommittedBytes = current.Bytes, ReservedBytes = 0 };
        Click("Reload");
        Assert.Contains("100%", Text("Notice"));
        Assert.False(Get<StackPanel>("Details").IsVisible);
        Assert.Equal(3,Get<StackPanel>("Options").Children.Count);
        Assert.False(Get<Button>("Change").IsEnabled);
        Click("Manage");
        Click("Manage");
        Click("Reload");
        Assert.False(Get<StackPanel>("Details").IsVisible);
        server.Data = Snapshot with { ReservedBytes = 800_000_000 };
        Click("Reload");
        Assert.Equal("The rest is temporarily held.", Text("Notice"));
        Assert.False(Get<StackPanel>("Details").IsVisible);
        CheckFrame(window, "reserved");
        CheckUnavailable();
    }

    private void CheckUnavailable()
    {
        server.Data = Snapshot with { CommittedBytes = current.Bytes, ReservedBytes = 0, Plans = [] };
        Click("Reload");
        Assert.Contains("100%", Text("Notice"));
        Assert.Contains("No upgrades", Text("Status"));
        Assert.False(Get<Button>("Change").IsVisible);
        server.Data = new Subscription(current with { Devices = 4 }, [], null);
        Click("Reload");
        Assert.Contains("4", Text("Devices"));
        Assert.Equal("Usage unavailable", Text("Usage"));
        server.Data = Snapshot with { ReservedBytes = long.MaxValue };
        Click("Reload");
        Assert.False(Get<ProgressBar>("Meter").IsVisible);
        server.Data = Snapshot with { ResetsAt = DateTimeOffset.UtcNow.AddMinutes(-1) };
        Click("Reload");
        Assert.Equal("Usage unavailable", Text("Usage"));
        server.Data = Snapshot with { CommittedBytes = current.Bytes - 1, ReservedBytes = 0 };
        Click("Reload");
        Assert.StartsWith("1 B available", Text("Available"));
        Assert.StartsWith("99%", Text("Notice"));
    }

    private void CheckReload(Window window)
    {
        using MemoryStream bytes = new();
        using Avalonia.Media.Imaging.WriteableBitmap frame = window.CaptureRenderedFrame()!;
        frame.Save(bytes);
        Assert.InRange(bytes.Length,1,24576);
        int before = server.Actions.Count;
        server.Data = Snapshot with { Profile = new AccountProfile("Test User", null, bytes.ToArray()) };
        server.Block = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Get<Button>("Reload").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        for (int i = 0; i < 20; i++) view.ConnectionFailed();
        server.Block.SetResult();
        PumpUntil(() => server.Actions.Count == before + 2 && Get<Button>("Reload").IsEnabled);
        view.ConnectionFailed();
        Assert.Equal(before + 2, server.Actions.Count);
        Assert.Equal("Test User", Text("ProfileHandle"));
        Assert.NotNull(Get<Image>("Avatar").Source);
        Assert.Equal("Telegram profile photo", Avalonia.Automation.AutomationProperties.GetName(Get<Image>("Avatar")));
        Assert.Null(Text("Initial"));
        server.Block = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Get<Button>("Reload").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        view.ShowAccount(false);
        Assert.Null(Text("Title"));
        Assert.Null(Get<Image>("Avatar").Source);
        Assert.False(Get<Border>("ProfileRow").IsVisible);
        Assert.Equal("MONTHLY PLAN",Text("ProfileHandle"));
        Assert.IsType<StackPanel>(window.Content).Children.Remove(view);
        window.Content = null;
        server.Data = new Subscription(null, [], null);
        window.Content = view;
        view.ShowAccount(true);
        server.Block.SetResult();
        PumpUntil(() => Text("Title") == "No active plan");
        Assert.False(Get<StackPanel>("Allowance").IsVisible);
        Assert.False(Get<StackPanel>("Actions").IsVisible);
        Assert.Equal(before + 4, server.Actions.Count);
    }

    private T Get<T>(string name) where T : Control => view.FindControl<T>(name)!;
    private string? Text(string name) => Get<TextBlock>(name).Text;
    private void Click(string name)
    {
        Button button = Get<Button>(name);
        Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled, name);
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        WaitForReload();
    }

    private void WaitForReload() => PumpUntil(() => Get<Button>("Reload").IsEnabled);

    private static void PumpUntil(Func<bool> ready)
    {
        Stopwatch deadline = Stopwatch.StartNew();
        do
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
            if (deadline.Elapsed > TimeSpan.FromSeconds(3)) throw new TimeoutException();
        } while (!ready());
    }

    private sealed class Responses : HttpMessageHandler
    {
        internal List<string> Actions { get; } = [];
        internal Guid PlanId { get; private set; }
        internal Subscription? Data { get; set; }
        internal TaskCompletionSource? Block { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            JsonElement input = await request.Content!.ReadFromJsonAsync<JsonElement>(token);
            Actions.Add(input.GetProperty("action").GetString()!);
            PlanId = input.GetProperty("planId").GetGuid();
            HttpResponseMessage response = Data == null ? new(HttpStatusCode.Conflict)
                : new(HttpStatusCode.OK) { Content = JsonContent.Create(Data) };
            if (Block != null) await Block.Task;
            return response;
        }
    }
}
