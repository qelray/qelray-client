using System.Net;

namespace Ma.Vpn.Desktop;

// Exact default/LAN user proxy snapshot. Do not log or persist these
// strings without current-user protection: prior settings may be private.
[Flags]
internal enum UserProxyFlags : uint
{
    Direct = 1, Proxy = 2, AutoConfig = 4, AutoDetect = 8
}

internal sealed record UserProxySnapshot(UserProxyFlags Flags, string? Server, string? Bypass, string? AutoConfigUrl)
{
    internal bool IsSane => Flags != 0 &&
        (Flags & ~(UserProxyFlags.Direct | UserProxyFlags.Proxy | UserProxyFlags.AutoConfig | UserProxyFlags.AutoDetect)) == 0 &&
        Bounded(Server) && Bounded(Bypass) && Bounded(AutoConfigUrl);
    // WinINet may represent an absent optional string as null or empty.
    // Normalize only this equivalent representation, never changed flags,
    // a proxy address, bypass host, or PAC URL.
    internal bool SameOptions(UserProxySnapshot? other)=>other is not null &&
        Flags==other.Flags && string.Equals(Server??"",other.Server??"",StringComparison.Ordinal) &&
        string.Equals(Bypass??"",other.Bypass??"",StringComparison.Ordinal) &&
        string.Equals(AutoConfigUrl??"",other.AutoConfigUrl??"",StringComparison.Ordinal);
    internal bool HasExistingPolicy => (Flags & (UserProxyFlags.Proxy | UserProxyFlags.AutoConfig | UserProxyFlags.AutoDetect)) != 0;
    private static bool Bounded(string? value) => value is null || value.Length <= 8192 &&
        value.IndexOfAny(['\0', '\r', '\n']) < 0;
}

// A future write backend must persist this record atomically and protect
// it under the current user before changing any OS settings. The record
// contains no credential and does not authorize an endpoint or listener.
internal sealed record UserProxyOwnership(Guid SessionId, string OwnerScope, int Port,
    UserProxySnapshot Previous, UserProxySnapshot Applied);

internal enum UserProxyPrepareResult
{
    Prepared, Unavailable, Invalid, ExistingPolicyConflict, ListenerNotVerified
}

internal enum UserProxyRecovery
{
    RestorePrevious, AlreadyRestored, ForeignSettingsChanged, Unavailable, InvalidOwnership
}

internal static class SystemProxyOwnership
{
    private static bool ValidScope(string? scope) => !string.IsNullOrWhiteSpace(scope) &&
        scope.Length <= 256 && scope.IndexOfAny(['\0', '\r', '\n']) < 0;

    // This is a pure policy calculation, not a settings writer. A
    // compatible HTTP proxy on IPv4 loopback must be
    // independently verified before making any OS change.
    internal static UserProxyPrepareResult Prepare(string ownerScope, Guid sessionId, UserProxySnapshot? current,
        IPEndPoint? localHttpListener, bool proxyTrafficVerified, bool replaceExistingPolicy,
        out UserProxyOwnership? ownership)
    {
        ownership = null;
        if(!ValidScope(ownerScope) || sessionId == Guid.Empty || localHttpListener is null ||
           !IPAddress.Loopback.Equals(localHttpListener.Address) || localHttpListener.Port is < 1 or > 65535)
            return UserProxyPrepareResult.Invalid;
        if(current is null) return UserProxyPrepareResult.Unavailable;
        if(!current.IsSane) return UserProxyPrepareResult.Invalid;
        if(!proxyTrafficVerified) return UserProxyPrepareResult.ListenerNotVerified;
        if(current.HasExistingPolicy && !replaceExistingPolicy) return UserProxyPrepareResult.ExistingPolicyConflict;
        var applied=Expected(localHttpListener.Port);
        // An identical setting is not evidence that we own it.
        if(current.SameOptions(applied))return UserProxyPrepareResult.ExistingPolicyConflict;
        ownership=new(sessionId,ownerScope,localHttpListener.Port,current,applied);
        return UserProxyPrepareResult.Prepared;
    }

    private static UserProxySnapshot Expected(int port) =>
        new(UserProxyFlags.Proxy,FormattableString.Invariant($"http=127.0.0.1:{port};https=127.0.0.1:{port}"),"", "");

    // Recovery must never overwrite a setting that changed after acquisition.
    // Native writes are not atomic compare-and-swap; the caller must re-read
    // immediately before and after the write, and preserve a conflict record.
    internal static UserProxyRecovery DecideRecovery(string ownerScope, Guid sessionId,
        UserProxyOwnership? saved, UserProxySnapshot? current)
    {
        if(saved is null || !ValidScope(ownerScope) || sessionId==Guid.Empty || saved.SessionId!=sessionId ||
           !string.Equals(saved.OwnerScope,ownerScope,StringComparison.Ordinal) || saved.Port is <1 or >65535 ||
           saved.Previous is not { IsSane:true } || saved.Applied!=Expected(saved.Port) || saved.Previous.SameOptions(saved.Applied))
            return UserProxyRecovery.InvalidOwnership;
        if(current is null || !current.IsSane)return UserProxyRecovery.Unavailable;
        if(current.SameOptions(saved.Previous))return UserProxyRecovery.AlreadyRestored;
        return current.SameOptions(saved.Applied)?UserProxyRecovery.RestorePrevious:UserProxyRecovery.ForeignSettingsChanged;
    }
}
