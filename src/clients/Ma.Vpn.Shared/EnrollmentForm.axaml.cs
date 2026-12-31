using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Ma.Vpn.Desktop;

public sealed partial class EnrollmentForm : UserControl
{
    private static bool UsePilot => OperatingSystem.IsWindows() || OperatingSystem.IsAndroid();
    private byte[]? verifier;
    private bool launching;
    internal bool RegisteredByBot { get; private set; }
#if ANDROID
    private bool nativeTelegram;
    internal bool TelegramPending => nativeTelegram;
#endif
    internal event EventHandler<RoutedEventArgs>? Submitted;

    public EnrollmentForm()
    {
        InitializeComponent();
#if ANDROID
        Google.IsVisible = false;
        TelegramBrowser.IsVisible = true;
        TelegramBrowser.Content = "Use Telegram in Chrome";
        EnrollmentDescription.Text = "Use Telegram on this phone or verify email in your browser.";
#endif
        Manual.IsVisible = !UsePilot;
        DetachedFromVisualTree += (_, _) => ClearLogin();
    }

    private async void OpenBot(object? sender, RoutedEventArgs args)
    {
        if (launching || TopLevel.GetTopLevel(this) is not TopLevel top) return;
        ClearLogin();
        launching = true;
        try
        {
            EnrollmentDescription.Text = "Send /invite to @QelrayBot in private. Paste its reply below within five minutes.";
            Prompt.Text = "One-time Telegram invitation";
            Code.Watermark = "Paste the TG1 invitation";
            if (!await top.Launcher.LaunchUriAsync(new Uri("https://t.me/QelrayBot?start=invite")))
                throw new IOException();
        }
        catch (Exception)
        {
            EnrollmentDescription.Text = "Open Telegram and send /invite privately to @QelrayBot.";
        }
        finally { launching = false; }
    }

    private async void OpenLogin(object? sender, RoutedEventArgs args)
    {
        if (launching || TopLevel.GetTopLevel(this) is not TopLevel top) return;
#if ANDROID
        if (sender == Telegram)
        {
            ClearLogin();
            verifier = RandomNumberGenerator.GetBytes(32);
            nativeTelegram = true;
            Submitted?.Invoke(this, args);
            return;
        }
#endif
        launching = true;
        Providers.IsEnabled = Enroll.IsEnabled = false;
        ClearLogin();
        byte[] pending = RandomNumberGenerator.GetBytes(32);
        verifier = pending;
        string provider = sender == Google ? "google" : (sender == Telegram || sender == TelegramBrowser) ? "telegram" : "email";
        try
        {
            if (!await LaunchBrowserAsync(top, provider, pending)) throw new IOException();
            if (pending != verifier) return;
            Providers.IsVisible = Manual.IsVisible = false;
            Back.IsVisible = true;
            Prompt.Text = "Eight-digit Qelray code from your browser";
            Code.Watermark = "Sign-in code";
            Code.MaxLength = 8;
            Enroll.Content = "Sign in and register this device";
            EnrollmentDescription.Text = "Finish in your browser and enter the final code here within five minutes.";
        }
#if ANDROID
        catch (Android.Content.ActivityNotFoundException) when (sender == TelegramBrowser)
        {
            ClearLogin();
            EnrollmentDescription.Text = "Chrome is unavailable. Enable Chrome or choose another sign-in method.";
        }
#endif
        catch (Exception) { ClearLogin(); EnrollmentDescription.Text = "Unable to open your browser. Try again."; }
        finally { launching = false; Providers.IsEnabled = Enroll.IsEnabled = true; }
    }

    private static async Task<bool> LaunchBrowserAsync(TopLevel top, string provider, byte[] pending)
    {
#if ANDROID
        if (provider == "telegram")
        {
            Ma.Vpn.Mobile.TelegramLogin.OpenChrome(pending);
            return true;
        }
#endif
        return await top.Launcher.LaunchUriAsync(ManagedDeviceSession.LoginUri(provider, pending));
    }

    private void SubmitClick(object? sender, RoutedEventArgs args)
    {
        if (launching) return;
        if (verifier != null && (Code.Text is not {Length:8} code || !code.All(char.IsAsciiDigit)))
        {
            EnrollmentDescription.Text = "Enter all eight digits from the browser.";
            return;
        }
        Submitted?.Invoke(this,args);
    }

    private void Reset(object? sender, RoutedEventArgs args) => ClearLogin();
    internal void ClearLogin()
    {
        if (verifier != null) CryptographicOperations.ZeroMemory(verifier);
        verifier = null;
        Code.Text = Origin.Text = null;
        Code.MaxLength = 80;
        Code.Watermark = "Enrollment code";
        Enroll.Content = "Enroll device";
        Providers.IsVisible = true;
        Back.IsVisible = false;
        Manual.IsVisible = !UsePilot;
#if ANDROID
        nativeTelegram = false;
        EnrollmentDescription.Text = "Use Telegram on this phone or verify email in your browser.";
#else
        EnrollmentDescription.Text = "Choose a sign-in method. Your browser will give you a code for this device.";
#endif
        Prompt.Text = "Or use a one-time invitation";
    }

    internal async Task<bool> SubmitAsync(ManagedDeviceSession account, CancellationToken token)
    {
#if ANDROID
        bool useTelegram = nativeTelegram;
#endif
        RegisteredByBot = false;
        string? code = Code.Text;
        string? origin = UsePilot ? ManagedDeviceSession.CustomerOrigin : Origin.Text;
        byte[]? pending = verifier;
        verifier = null;
        ClearLogin();
        if (pending == null && code?.Trim().StartsWith("TG1.", StringComparison.Ordinal) == true)
        {
            RegisteredByBot = await account.RegisterBotInviteAsync(code.Trim(), token);
            return RegisteredByBot;
        }
        if (pending == null) return await account.EnrollAsync(origin,code,token);
        try
        {
#if ANDROID
            if (useTelegram) code = await Ma.Vpn.Mobile.TelegramLogin.SignInAsync(pending, token);
#endif
            return await account.RegisterAsync(pending, code, token);
        }
        finally { CryptographicOperations.ZeroMemory(pending); }
    }
}
