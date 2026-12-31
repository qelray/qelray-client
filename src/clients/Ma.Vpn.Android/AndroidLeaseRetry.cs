using System.Net.Http;
using Ma.Vpn.Desktop;

namespace Ma.Vpn.Mobile;

internal sealed class AndroidLeaseRetry
{
    private int pending;
    private int failures;

    internal TimeSpan Delay { get; private set; }

    internal static async Task<ManagedLease> WaitAsync(ManagedLease previous,
        Func<CancellationToken, Task<ManagedLease?>> poll, CancellationToken token)
    {
        var retry = new AndroidLeaseRetry();
        while (true)
        {
            await Task.Delay(retry.Delay, token);
            ManagedLease? next;
            try { next = await poll(token); }
            catch (Exception error) when (!token.IsCancellationRequested &&
                error is HttpRequestException or IOException or OperationCanceledException or TimeoutException)
            {
                retry.Failed();
                continue;
            }
            token.ThrowIfCancellationRequested();
            if (next is null)
            {
                retry.Pending();
                continue;
            }
            if (next.LeaseId == Guid.Empty || next.LeaseId == previous.LeaseId ||
                next.Region != previous.Region || next.ValidFor <= TimeSpan.Zero)
                throw new InvalidDataException();
            return next;
        }
    }

    internal void Pending()
    {
        failures = 0;
        Delay = TimeSpan.FromMilliseconds(pending switch
        {
            0 => 250,
            1 => 500,
            2 or 3 => 1000,
            4 => 2000,
            _ => 5000
        });
        pending = Math.Min(5, pending + 1);
    }

    internal void Failed()
    {
        pending = 0;
        Delay = TimeSpan.FromSeconds(Math.Min(5, 1 << failures));
        failures = Math.Min(3, failures + 1);
    }
}
