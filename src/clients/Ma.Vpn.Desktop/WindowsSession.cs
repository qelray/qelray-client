using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Ma.Vpn.Desktop;

// The Windows local-profile pilot stores no profile or proxy password on disk.
// The foreground engine must pass strict hybrid DNS + HTTPS before readiness.
// A single outstanding health query prevents stale results being reused.
internal sealed class WindowsSession
{
    private readonly object gate = new();
    private readonly string executable = Path.Combine(AppContext.BaseDirectory, "mavpn.exe");
    private string? profile;
    private Process? child;
    private bool connected;
    private int port;
    private string? user, password;
    private TaskCompletionSource<bool>? pending;

    private static string? ExpectedHash => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "83db20171dd1bcaaf20fb62fd4047696455c7087c57ff45002063d1831f39f78",
        Architecture.X86 => "bc4b0db48572f0b46e5552a5fe65e81ceffb2c9632028ac11b423e39c943c53b",
        Architecture.Arm64 => "c5eb950fb9c697f7b07a1e82673c48ce4b100d5055ec5de4e596242e7923ffbc",
        _ => null
    };

    public bool HasProfile { get { lock (gate) return profile != null; } }
    public bool HasSocket { get { lock (gate) return connected && child != null && !child.HasExited; } }
    public bool OwnsProcess { get { lock (gate) return child != null; } }
    public bool Exited { get { lock (gate) return child?.HasExited == true; } }
    public string? ProxyCommand
    {
        get
        {
            lock (gate)
                return connected && child != null && !child.HasExited && user != null && password != null
                    ? $"curl.exe --noproxy \"\" --proxy socks5h://127.0.0.1:{port} --proxy-user \"{user}:{password}\" https://example.com/"
                    : null;
        }
    }

    public bool Verified()
    {
        var pin = ExpectedHash;
        if (!OperatingSystem.IsWindows() || pin is not { Length: 64 }) return false;
        try { using var f = File.OpenRead(executable); return Convert.ToHexStringLower(SHA256.HashData(f)) == pin; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private Process NewProcess(string command)
    {
        if (!Verified()) throw new InvalidOperationException("Engine not verified.");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.ArgumentList.Add(command);
        return new Process { StartInfo = start, EnableRaisingEvents = true };
    }

    public async Task<string?> ImportAsync(string? input)
    {
        var reason = PanelLink.Prepare(input, out var link);
        if (reason != null) return reason;
        lock (gate) if (child != null) return "Disconnect before replacing the local profile.";
        using var p = NewProcess("check-profile");
        p.OutputDataReceived += (_, _) => { };
        p.ErrorDataReceived += (_, _) => { };
        if (!p.Start()) return "Could not start the verified engine.";
        p.BeginOutputReadLine(); p.BeginErrorReadLine();
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            await p.StandardInput.WriteLineAsync(link.AsMemory(), deadline.Token);
            p.StandardInput.Close();
            await p.WaitForExitAsync(deadline.Token);
            if (p.ExitCode != 0) return "Use a numeric IPv4 VLESS/REALITY/Vision profile with strict hybrid enabled.";
            lock (gate)
            {
                if (child != null) return "Disconnect before replacing the local profile.";
                profile = link;
            }
            return null;
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            if (!p.HasExited) p.Kill();
            return "Profile validation did not finish.";
        }
    }

    public void Connect()
    {
        lock (gate)
        {
            if (child != null || profile is not { } ownedLink) throw new InvalidOperationException();
            var p = NewProcess("serve");
            p.OutputDataReceived += (_, e) => { if (e.Data != null) Apply(p, e.Data); };
            p.ErrorDataReceived += (_, _) => { };
            p.Exited += (_, _) => Clear(p);
            try
            {
                if (!p.Start()) throw new InvalidOperationException();
                child = p;
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                _ = SendInitialAsync(p, ownedLink);
            }
            catch { if (ReferenceEquals(child, p)) child = null; p.Dispose(); throw; }
        }
    }

    private static async Task SendInitialAsync(Process p, string link)
    {
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            await p.StandardInput.WriteLineAsync(link.AsMemory(), deadline.Token);
            await p.StandardInput.FlushAsync(deadline.Token);
        }
        catch
        {
            try { if (!p.HasExited) p.Kill(); } catch { }
        }
    }

    private void Clear(Process p)
    {
        lock (gate)
        {
            if (!ReferenceEquals(child, p)) return;
            ResetConnection();
        }
    }

    private void ResetConnection()
    {
        connected = false; port = 0; user = password = null;
        pending?.TrySetResult(false); pending = null;
    }

    private void Apply(Process p, string line)
    {
        lock (gate)
        {
            if (!ReferenceEquals(child, p) || line.Length > 1500) return;
            try
            {
                using var json = JsonDocument.Parse(line);
                var r = json.RootElement;
                switch (r.GetProperty("state").GetString())
                {
                    case "connected":
                        if (connected || r.GetProperty("host").GetString() != "127.0.0.1" ||
                            !r.GetProperty("port").TryGetInt32(out int localPort) || localPort is < 1 or > 65535 ||
                            r.GetProperty("username").GetString() != "mavpn" ||
                            r.GetProperty("password").GetString() is not { Length: 43 } secret ||
                            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) ||
                            r.GetProperty("lifetime_seconds").GetInt32() != 900)
                            throw new InvalidDataException("Invalid status.");
                        port = localPort; user = "mavpn"; password = secret; connected = true;
                        break;
                    case "health":
                        var waiter = pending; pending = null;
                        waiter?.TrySetResult(connected && r.GetProperty("ok").GetBoolean());
                        break;
                    case "failed":
                    case "disconnected":
                        ResetConnection();
                        break;
                    case "verifying": break;
                    default: throw new InvalidDataException("Invalid status.");
                }
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or InvalidDataException or FormatException)
            {
                ResetConnection();
                try { if (!p.HasExited) p.Kill(); } catch { }
            }
        }
    }

    public async Task<bool> CheckAsync(CancellationToken token)
    {
        Process p;
        TaskCompletionSource<bool> waiter;
        lock (gate)
        {
            if (!connected || child is not { } current || current.HasExited || pending != null) return false;
            p = current; waiter = new(TaskCreationOptions.RunContinuationsAsynchronously); pending = waiter;
        }
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            await p.StandardInput.WriteLineAsync("status".AsMemory(), deadline.Token);
            await p.StandardInput.FlushAsync(deadline.Token);
            return await waiter.Task.WaitAsync(deadline.Token);
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or InvalidOperationException)
        {
            // Do not clear the waiter on timeout. Drain the late result before
            // allowing another status request, or stop the child.
            return false;
        }
    }

    public async Task StopAsync()
    {
        Process? p;
        lock (gate) { p = child; ResetConnection(); }
        if (p == null) return;
        try
        {
            if (!p.HasExited)
            {
                try
                {
                    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await p.StandardInput.WriteLineAsync("disconnect".AsMemory(), deadline.Token);
                    p.StandardInput.Close();
                    await p.WaitForExitAsync(deadline.Token);
                }
                catch (Exception e) when (e is IOException or OperationCanceledException or InvalidOperationException)
                {
                    if (!p.HasExited) p.Kill();
                    await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
                }
            }
        }
        finally
        {
            lock (gate)
            {
                if (ReferenceEquals(child, p) && p.HasExited) { child = null; p.Dispose(); }
            }
        }
    }
}
