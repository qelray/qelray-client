using System.Runtime.Versioning;

namespace Ma.Vpn.Desktop;

// Dormant native port. The future app mode must use this only through an
// exclusive protected-journal SystemProxyTransaction and verified HTTP
// listener. There is deliberately no command-line global proxy setter.
[SupportedOSPlatform("windows")]
internal sealed class WindowsUserProxySettings : IUserProxySettings
{
    public UserProxySnapshot? Read()=>WindowsSystemProxySnapshot.SupportsCurrentUserSettings()
        ? WindowsSystemProxySnapshot.Read():null;
    public bool TryWrite(UserProxySnapshot settings)=>WindowsSystemProxySnapshot.TryWriteDefault(settings);
}
