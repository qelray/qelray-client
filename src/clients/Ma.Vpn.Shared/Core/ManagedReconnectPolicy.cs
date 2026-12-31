namespace Ma.Vpn.Desktop;

// An explicit connection intent, never proxy discovery or direct fallback.
// Backoff uses a monotonic clock and is reset by a verified connection.
internal sealed class ManagedReconnectPolicy(TimeProvider? clock=null)
{
    private readonly TimeProvider time=clock??TimeProvider.System;
    private long failedAt;
    private TimeSpan delay;
    private int failures;
    private long? pendingSince;
    public bool Wanted { get; private set; }
    public string? Upstream { get; private set; }
    public bool CanAttempt => Wanted && time.GetElapsedTime(failedAt)>=delay;
    public void Begin(string? upstream)
    {
        if(upstream is not null&&!UpstreamProxy.TryParse(upstream,out _))throw new ArgumentException("Invalid upstream.");
        Wanted=true;
        Upstream=upstream;
        Connected();
    }
    public void Connected()
    {
        failures=0;
        pendingSince=null;
        delay=TimeSpan.Zero;
        failedAt=time.GetTimestamp();
    }
    // A successful authenticated pending response is not a transport failure.
    // Keep checking short server delivery windows, even after long idle waits.
    public void PendingAuthorization()
    {
        if(!Wanted)return;
        var now=time.GetTimestamp();
        pendingSince??=now;
        failures=0;
        delay=TimeSpan.FromSeconds(time.GetElapsedTime(pendingSince.Value)<TimeSpan.FromMinutes(2)?5:10);
        failedAt=now;
    }
    public void RetryLater()
    {
        if(!Wanted)return;
        pendingSince=null;
        failures=Math.Min(failures+1,4);
        delay=TimeSpan.FromSeconds(Math.Min(30,5*(1<<(failures-1))));
        failedAt=time.GetTimestamp();
    }
    public void Stop()
    {
        Wanted=false;
        Upstream=null;
        Connected();
    }
}
