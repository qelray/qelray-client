using System.Text;
using System.Text.Json;
using Java.Lang;
using Ma.Vpn.Desktop;

using Process = Java.Lang.Process;

namespace Ma.Vpn.Mobile;

internal sealed partial class AndroidEngine
{
    private static Process Start(params string[] arguments) => StartBinary("libmavpn.so", arguments);

    private static Process StartBinary(string name, params string[] arguments)
    {
        string directory = Android.App.Application.Context.ApplicationInfo?.NativeLibraryDir
            ?? throw new InvalidOperationException();
        string binary = Path.Combine(directory, name);
        if (!File.Exists(binary)) throw new FileNotFoundException();
        using var builder = new ProcessBuilder(new string[] { binary }.Concat(arguments).ToArray());
        builder.Environment()!["SSL_CERT_DIR"] = "/system/etc/security/cacerts";
        using var discard = new Java.IO.File("/dev/null");
        builder.RedirectError(discard);
        return builder.Start() ?? throw new IOException();
    }

    // Reject an invalid profile over the real pipe without opening a socket.
    internal Task<bool> CheckInstallationAsync(CancellationToken token) => Task.Run(async () =>
    {
        using Process child = Start("check-profile");
        using CancellationTokenRegistration expiry = token.Register(() => Kill(child));
        try
        {
            Stream input = child.OutputStream ?? throw new IOException();
            await input.WriteAsync("invalid\n"u8.ToArray(), token);
            await input.FlushAsync(token);
            using var reader = new StreamReader(child.InputStream ?? throw new IOException());
            string? reply = await reader.ReadLineAsync(token);
            if (reply is not { Length: > 0 and <= 512 }) return false;
            using JsonDocument result = JsonDocument.Parse(reply);
            return result.RootElement.GetProperty("state").GetString() == "failed" &&
                result.RootElement.GetProperty("reason").GetString() == "profile-refused";
        }
        finally { Kill(child); }
    }, token);

    internal async Task RunAsync(string profile, Action<ProxyAccess> connected, CancellationToken token, ManagedRun? run = null)
    {
        token.ThrowIfCancellationRequested();
        if (profile.Length is < 9 or > 4095 || !profile.StartsWith("vless://", StringComparison.Ordinal) ||
            profile.Any(char.IsControl)) throw new InvalidDataException();
        using Process child = await Task.Run(() => run is null ? Start("serve") : StartManaged(run.Lease), token);
        using CancellationTokenRegistration stop = token.Register(() => Kill(child));
        try
        {
            using var reader = new StreamReader(child.InputStream ?? throw new IOException(), Encoding.UTF8, false, 1024, true);
            ProxyAccess access = await Task.Run(() => HandshakeAsync(child, reader, profile, token, run != null), token);
            token.ThrowIfCancellationRequested();
            if (!child.IsAlive || run?.Lease.ValidFor <= TimeSpan.Zero) throw new IOException();
            connected(access);
            if (run is null) await Task.Run(() => child.WaitFor(), CancellationToken.None);
            else await MaintainAsync(child, reader, run, token);
        }
        finally
        {
            Kill(child);
        }
    }

    private static async Task<ProxyAccess> HandshakeAsync(Process child, StreamReader reader, string profile, CancellationToken token, bool managed)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(60));
        using CancellationTokenRegistration expiry = deadline.Token.Register(() => Kill(child));
        Stream input = child.OutputStream ?? throw new IOException();

        byte[] frame = Encoding.UTF8.GetBytes(profile + "\n");
        try
        {
            await input.WriteAsync(frame, deadline.Token);
            await input.FlushAsync(deadline.Token);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(frame); }
        using JsonDocument progress = await ReadFrameAsync(reader, deadline.Token);
        if (progress.RootElement.GetProperty("state").GetString() != "verifying") throw new InvalidDataException();
        using JsonDocument response = await ReadFrameAsync(reader, deadline.Token);
        return ProxyAccess.Parse(response.RootElement, managed);
    }

    private static void Kill(Process child)
    {
        try { if (child.IsAlive) child.DestroyForcibly(); }
        catch (Java.Lang.IllegalThreadStateException) { }
    }
}
