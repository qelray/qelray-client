using Android.Content;
using Ma.Vpn.Desktop;
using System.Net.Http.Json;
using System.Security.Cryptography;

namespace Ma.Vpn.Mobile;

internal static class TelegramLogin
{
    internal const string Host = "app1529016110-login.tg.dev";
    private static TaskCompletionSource<string>? waiting;
    private static readonly HttpClient Client = new(new HttpClientHandler
    {
        AllowAutoRedirect = false, UseCookies = false, AutomaticDecompression = System.Net.DecompressionMethods.GZip
    })
    {
        BaseAddress = new Uri(ManagedDeviceSession.LoginOrigin + "/api/device/customer/telegram/"),
        Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 8192
    };

    private sealed record Parameters(string ClientId, string Challenge);
    private sealed record Link(string Url);
    private sealed record Ticket(string Code);
    private static string Encode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+','-').Replace('/','_');

    internal static async Task<string> SignInAsync(byte[] verifier, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        CancellationToken ct = deadline.Token;
        using HttpResponseMessage start = await Client.PostAsJsonAsync("start",
            new { challenge = Encode(SHA256.HashData(verifier)) }, ct);
        start.EnsureSuccessStatusCode();
        Parameters? parameters = await start.Content.ReadFromJsonAsync<Parameters>(ct);
        if (parameters is null) throw new InvalidDataException();
        Uri uri = await RequestLinkAsync(parameters, ct);
        string code = await OpenAsync(uri, ct);
        using HttpResponseMessage end = await Client.PostAsJsonAsync("finish",
            new { verifier = Encode(verifier), code }, ct);
        end.EnsureSuccessStatusCode();
        Ticket? result = await end.Content.ReadFromJsonAsync<Ticket>(ct);
        return result?.Code ?? throw new InvalidDataException();
    }

    private static async Task<Uri> RequestLinkAsync(Parameters parameters, CancellationToken token)
    {
        if (parameters.ClientId != "9191387791"
            || parameters.Challenge is not { Length: 43 }
            || !parameters.Challenge.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new InvalidDataException();
        string redirect = Uri.EscapeDataString($"https://{Host}/tglogin");
        var endpoint = new Uri($"https://oauth.telegram.org/crossapp?client_id={parameters.ClientId}" +
            $"&response_type=code&scope=openid%20profile&redirect_uri={redirect}&android_sdk=1" +
            $"&code_challenge={parameters.Challenge}&code_challenge_method=S256");
        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        request.Headers.Accept.ParseAdd("application/json");
        using HttpResponseMessage response = await Client.SendAsync(request, token);
        response.EnsureSuccessStatusCode();
        Link? link = await response.Content.ReadFromJsonAsync<Link>(token);
        if (!Uri.TryCreate(link?.Url, UriKind.Absolute, out Uri? uri) ||
            uri.Scheme != "tg" || uri.Host != "resolve" || uri.UserInfo.Length != 0)
            throw new InvalidDataException();
        return uri;
    }

    internal static void OpenChrome(byte[] verifier)
    {
        Uri login = ManagedDeviceSession.LoginUri("telegram", verifier);
        using var intent = new Intent(Intent.ActionView, Android.Net.Uri.Parse(login.AbsoluteUri));
        intent.SetPackage("com.android.chrome");
        intent.AddFlags(ActivityFlags.NewTask);
        Android.App.Application.Context.StartActivity(intent);
    }

    internal static void ReturnedToApp()
    {
        TaskCompletionSource<string>? source = Volatile.Read(ref waiting);
        if (source != null) _ = CancelMissingCallbackAsync(source);
    }

    private static async Task CancelMissingCallbackAsync(TaskCompletionSource<string> source)
    {
        await Task.Delay(TimeSpan.FromSeconds(2));
        if (ReferenceEquals(source, Volatile.Read(ref waiting))) source.TrySetCanceled();
    }

    private static async Task<string> OpenAsync(Uri uri, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var source = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (Interlocked.CompareExchange(ref waiting, source, null) != null) throw new InvalidOperationException();
        try
        {
            using var intent = new Intent(Intent.ActionView, Android.Net.Uri.Parse(uri.AbsoluteUri));
            intent.SetPackage("org.telegram.messenger");
            intent.AddFlags(ActivityFlags.NewTask);
            Android.App.Application.Context.StartActivity(intent);
            return await source.Task.WaitAsync(token);
        }
        finally { Interlocked.CompareExchange(ref waiting, null, source); }
    }

    internal static void Accept(Intent? intent)
    {
        TaskCompletionSource<string>? source = Volatile.Read(ref waiting);
        if (source == null || intent?.Action != Intent.ActionView || intent.Data is not { } uri ||
            uri.Scheme != "https" || uri.EncodedAuthority != Host || uri.EncodedPath != "/tglogin" ||
            uri.Fragment != null) return;
        if (uri.GetQueryParameter("error") != null) source.TrySetCanceled();
        else if (uri.GetQueryParameters("code") is [string code] && code.Length is > 0 and <= 2048)
            source.TrySetResult(code);
        else source.TrySetCanceled();
    }
}
