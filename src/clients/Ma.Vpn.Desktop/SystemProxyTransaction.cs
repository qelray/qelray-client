using System.Net;

namespace Ma.Vpn.Desktop;

// These interfaces are deliberately not wired to the desktop yet. A native
// writer must be paired with a protected, durable current-user journal,
// independently verified local HTTP listener, and single-owner mutex.
internal interface IUserProxySettings
{
    UserProxySnapshot? Read();
    bool TryWrite(UserProxySnapshot settings);
}

internal interface IUserProxyJournal
{
    bool TryLoad(out UserProxyOwnership? ownership);
    // Must durably create without overwriting an existing record.
    bool TryCreate(UserProxyOwnership ownership);
    // Must remove only the exact saved record, never another owner's state.
    bool TryRemove(UserProxyOwnership ownership);
}

internal enum SystemProxyTransactionResult
{
    Acquired, Restored, AlreadyRestored, Invalid, ExistingPolicyConflict,
    ListenerNotVerified, StoreUnavailable, SettingsUnavailable,
    OutstandingRecovery, ForeignSettingsChanged, WriteFailed, RecoveryRequired
}

// Pure orchestration over injected ports. A host must serialize operations
// per Windows user. It never uses a proxy address supplied by a server or
// user input and never mutates settings before ownership is durably recorded.
internal sealed class SystemProxyTransaction(IUserProxySettings settings,IUserProxyJournal journal)
{
    internal SystemProxyTransactionResult Acquire(string ownerScope,Guid sessionId,IPEndPoint listener,
        bool proxyTrafficVerified,bool replaceExistingPolicy)
    {
        if(!journal.TryLoad(out var existing))return SystemProxyTransactionResult.StoreUnavailable;
        if(existing is not null)return SystemProxyTransactionResult.OutstandingRecovery;
        var prepared=SystemProxyOwnership.Prepare(ownerScope,sessionId,settings.Read(),listener,
            proxyTrafficVerified,replaceExistingPolicy,out var record);
        if(prepared!=UserProxyPrepareResult.Prepared||record is null)
            return prepared switch
            {
                UserProxyPrepareResult.Unavailable=>SystemProxyTransactionResult.SettingsUnavailable,
                UserProxyPrepareResult.ExistingPolicyConflict=>SystemProxyTransactionResult.ExistingPolicyConflict,
                UserProxyPrepareResult.ListenerNotVerified=>SystemProxyTransactionResult.ListenerNotVerified,
                _=>SystemProxyTransactionResult.Invalid
            };
        if(!journal.TryCreate(record))return SystemProxyTransactionResult.StoreUnavailable;
        // A competing desktop tool may have changed settings after the
        // initial read. We have not written anything and must not overwrite it.
        var beforeWrite=settings.Read();
        if(!record.Previous.SameOptions(beforeWrite))
            return journal.TryRemove(record)
                ? beforeWrite is null?SystemProxyTransactionResult.SettingsUnavailable:SystemProxyTransactionResult.ForeignSettingsChanged
                : SystemProxyTransactionResult.RecoveryRequired;
        var written=settings.TryWrite(record.Applied);
        var after=settings.Read();
        if(written&&record.Applied.SameOptions(after))return SystemProxyTransactionResult.Acquired;
        if(record.Previous.SameOptions(after))
            return journal.TryRemove(record)?SystemProxyTransactionResult.WriteFailed:SystemProxyTransactionResult.RecoveryRequired;
        // A false setter result may still have applied the exact target.
        // Restore only if policy confirms we still own the complete state.
        if(record.Applied.SameOptions(after))
        {
            var recovered=Recover(ownerScope,sessionId);
            return recovered is SystemProxyTransactionResult.Restored or SystemProxyTransactionResult.AlreadyRestored
                ? SystemProxyTransactionResult.WriteFailed:SystemProxyTransactionResult.RecoveryRequired;
        }
        // Unavailable/partially modified/foreign settings: retain journal for
        // explicit review. Never invent a baseline or overwrite a difference.
        return SystemProxyTransactionResult.RecoveryRequired;
    }

    internal SystemProxyTransactionResult Recover(string ownerScope,Guid sessionId)
    {
        if(!journal.TryLoad(out var record))return SystemProxyTransactionResult.StoreUnavailable;
        if(record is null)return SystemProxyTransactionResult.AlreadyRestored;
        var result=SystemProxyOwnership.DecideRecovery(ownerScope,sessionId,record,settings.Read());
        if(result==UserProxyRecovery.AlreadyRestored)
            return journal.TryRemove(record)?SystemProxyTransactionResult.AlreadyRestored:SystemProxyTransactionResult.RecoveryRequired;
        if(result==UserProxyRecovery.Unavailable)return SystemProxyTransactionResult.SettingsUnavailable;
        if(result==UserProxyRecovery.InvalidOwnership)return SystemProxyTransactionResult.Invalid;
        if(result!=UserProxyRecovery.RestorePrevious)return SystemProxyTransactionResult.ForeignSettingsChanged;
        // Guard again immediately before writing. WinINet does not provide
        // an atomic compare-and-swap against external applications.
        var recheck=SystemProxyOwnership.DecideRecovery(ownerScope,sessionId,record,settings.Read());
        if(recheck==UserProxyRecovery.AlreadyRestored)
            return journal.TryRemove(record)?SystemProxyTransactionResult.AlreadyRestored:SystemProxyTransactionResult.RecoveryRequired;
        if(recheck!=UserProxyRecovery.RestorePrevious)return SystemProxyTransactionResult.RecoveryRequired;
        _=settings.TryWrite(record.Previous);
        if(!record.Previous.SameOptions(settings.Read()))return SystemProxyTransactionResult.RecoveryRequired;
        return journal.TryRemove(record)?SystemProxyTransactionResult.Restored:SystemProxyTransactionResult.RecoveryRequired;
    }
}
