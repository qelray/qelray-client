using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Ma.Vpn.Desktop;

internal sealed class CliSession
{
    private readonly string executable = Path.Combine(AppContext.BaseDirectory, "mavpn");
    private readonly string state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mavpn");
    private Process? child;
    private readonly SelectedAppSession? selectedApp = (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()) && DesktopCapabilities.Current.LocalProfiles ? new() : null;
    private static bool SupportsLinuxEngine => OperatingSystem.IsLinux() && DesktopCapabilities.Current.LocalProfiles;
    public bool UsesLoopbackProxy => selectedApp != null;
    public bool SupportsManaged => DesktopCapabilities.Current.Managed;
    public string? ProxyCommand => selectedApp?.ProxyCommand;

    public bool HasProfile => selectedApp?.HasProfile ?? (SupportsLinuxEngine && File.Exists(Path.Combine(state, "profile")));
    public bool HasSocket => selectedApp?.HasSocket ?? (SupportsLinuxEngine && File.Exists(Path.Combine(state, "control.sock")));
    public bool OwnsProcess => selectedApp?.OwnsProcess ?? (child != null);
    public bool Exited => selectedApp?.Exited ?? (child?.HasExited == true);

    public bool Verified()
    {
        if (selectedApp != null) return selectedApp.Verified();
        if (!SupportsLinuxEngine) return false;

        try
        {
            using FileStream file = File.OpenRead(executable);
            string? pin = EnginePins.Current;
            return pin != null && Convert.ToHexStringLower(SHA256.HashData(file)) == pin;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private Process Start(string command, DataReceivedEventHandler? onError = null)
    {
        if (!SupportsLinuxEngine)
            throw new PlatformNotSupportedException("The Linux VPN engine is unavailable on this platform.");

        ProcessStartInfo settings = new(executable)
        {
            UseShellExecute = false, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        settings.ArgumentList.Add(command);
        Process process = Process.Start(settings) ?? throw new InvalidOperationException();
        // No subprocess output is displayed, recorded or parsed for connection state.
        process.BeginOutputReadLine();
        if (onError != null) process.ErrorDataReceived += onError;
        process.BeginErrorReadLine();
        return process;
    }

    public void Connect()
    {
        if (selectedApp != null) { selectedApp.Connect(); return; }
        if (child != null) throw new InvalidOperationException();
        child = Start("connect");
        child.StandardInput.Close();
    }

    public async Task<string?> ImportAsync(string? input)
    {
        if (selectedApp != null) return await selectedApp.ImportAsync(input);
        var error = PanelLink.Prepare(input, out var link);
        if (error != null) return error;
        const string fallback = "Import failed. Check the CLI and private storage.";
        string reason = fallback;
        void Classify(object sender, DataReceivedEventArgs args)
        {
            if (args.Data is null) return;
            reason = args.Data switch
            {
                "Unsupported profile." => "Check the UUID, REALITY key, SNI, fingerprint and short ID.",
                "Pilot busy. Disconnect before changing profiles." => "Disconnect the active Qelray session before import.",
                "Cannot store profile." or "Cannot create private directory." or
                "Cannot open private directory." or "Private directory must be owned by you with mode 0700."
                    => "Check ownership and permissions of ~/.mavpn (0700).",
                _ => fallback
            };
        }
        return await RunAsync("import", link, CancellationToken.None, Classify) ? null : reason;
    }

    public Task<bool> CheckAsync(CancellationToken token) => selectedApp?.CheckAsync(token) ?? RunAsync("status", null, token);

    private async Task<bool> RunAsync(string command, string? input, CancellationToken token, DataReceivedEventHandler? onError = null)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(14));
        using var process = Start(command, onError);
        try
        {
            if (input != null) await process.StandardInput.WriteAsync(input.AsMemory(), limit.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(limit.Token);
            return process.ExitCode == 0;
        }
        catch (Exception e) when (e is OperationCanceledException or IOException)
        {
            if (!process.HasExited) process.Kill();
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
            return false;
        }
    }

    // Signal only our foreground child. The shared disconnect command could
    // inadvertently stop another session if the owner restarted from the CLI.
    [DllImport("libc", EntryPoint = "kill")]
    private static extern int Signal(int pid, int signal);

    public async Task StopAsync()
    {
        if (selectedApp != null) { await selectedApp.StopAsync(); return; }
        if (child == null) return;
        var process = child;
        if (!process.HasExited)
        {
            Signal(process.Id, 2);
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4)); }
            catch (TimeoutException)
            {
                if (!process.HasExited) process.Kill();
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
            }
        }
        process.Dispose();
        child = null;
    }
}
