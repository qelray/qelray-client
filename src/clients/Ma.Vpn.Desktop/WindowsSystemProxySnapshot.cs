using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Ma.Vpn.Desktop;

// WinINet default/LAN proxy projection. Never log the snapshot. The
// write port is dormant until integrated with verified HTTP ingress and
// protected ownership/cleanup; no WinHTTP, RAS, routing, or driver changes.
[SupportedOSPlatform("windows")]
internal static class WindowsSystemProxySnapshot
{
    private const uint PerConnectionOption=75, Flags=1, ProxyServer=2, ProxyBypass=3, AutoConfigUrl=4, FlagsUi=10;

    [StructLayout(LayoutKind.Explicit)]
    private struct OptionValue
    {
        [FieldOffset(0)] internal uint Dword;
        [FieldOffset(0)] internal IntPtr String;
        [FieldOffset(0)] internal long FileTime;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Option
    {
        internal uint Id;
        internal OptionValue Value;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct OptionList
    {
        internal uint Size;
        internal IntPtr Connection;
        internal uint Count;
        internal uint Error;
        internal IntPtr Options;
    }
    [DllImport("wininet.dll",EntryPoint="InternetQueryOptionW",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetQueryOption(IntPtr internet,uint option,ref OptionList list,ref uint length);
    [DllImport("wininet.dll",EntryPoint="InternetSetOptionW",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOptions(IntPtr internet,uint option,ref OptionList list,uint length);
    [DllImport("wininet.dll",EntryPoint="InternetSetOptionW",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetNotification(IntPtr internet,uint option,IntPtr buffer,uint length);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalFree(IntPtr memory);

    internal static UserProxySnapshot? Read()
    {
        if(!OperatingSystem.IsWindows())return null;
        // IE8+ and Windows 7+ expose UI flags; use legacy Flags only
        // if the first read is unsupported. Refuse ambiguous data.
        if(TryRead(FlagsUi,out var snapshot))return snapshot;
        return TryRead(Flags,out snapshot)?snapshot:null;
    }

    // A managed per-machine proxy policy is not ours to change.
    internal static bool SupportsCurrentUserSettings()
    {
        if(!OperatingSystem.IsWindows())return false;
        const string policyPath=@"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
        try
        {
            foreach(var root in new[]{Registry.LocalMachine,Registry.CurrentUser})
            {
                using var policy=root.OpenSubKey(policyPath,false);
                if(policy?.GetValue("ProxySettingsPerUser") is {} configured &&
                   (configured is not int flag||flag!=1))return false;
                // Refuse policy-owned proxy/PAC rather than attempting to
                // override or alter policy. Read only.
                if(policy is not null&&policy.GetValueNames().Any(name=>name is
                    "ProxyEnable" or "ProxyServer" or "ProxyOverride" or "AutoConfigURL" or "AutoDetect"))return false;
            }
            return true;
        }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Security.SecurityException){return false;}
    }

    // Only the serialized SystemProxyTransaction backend should call this
    // after durable ownership is recorded. WinINet setters are not atomic
    // CAS operations; readback and conflict refusal remain mandatory.
    internal static bool TryWriteDefault(UserProxySnapshot snapshot)
    {
        if(!SupportsCurrentUserSettings()||!snapshot.IsSane)return false;
        var optionSize=Marshal.SizeOf<Option>();
        var memory=Marshal.AllocHGlobal(checked(optionSize*4));
        var owned=new IntPtr[3];
        try
        {
            owned[0]=snapshot.Server is null?IntPtr.Zero:Marshal.StringToHGlobalUni(snapshot.Server);
            owned[1]=snapshot.Bypass is null?IntPtr.Zero:Marshal.StringToHGlobalUni(snapshot.Bypass);
            owned[2]=snapshot.AutoConfigUrl is null?IntPtr.Zero:Marshal.StringToHGlobalUni(snapshot.AutoConfigUrl);
            Option[] options=[new(){Id=Flags,Value=new(){Dword=(uint)snapshot.Flags}},
                new(){Id=ProxyServer,Value=new(){String=owned[0]}},
                new(){Id=ProxyBypass,Value=new(){String=owned[1]}},
                new(){Id=AutoConfigUrl,Value=new(){String=owned[2]}}];
            for(var i=0;i<options.Length;i++)Marshal.StructureToPtr(options[i],IntPtr.Add(memory,i*optionSize),false);
            var list=new OptionList{Size=(uint)Marshal.SizeOf<OptionList>(),Count=4,Options=memory};
            var set=InternetSetOptions(IntPtr.Zero,PerConnectionOption,ref list,list.Size);
            // Notifications are not a validity result. The transaction
            // independently reads back the complete snapshot.
            const uint settingsChanged=95,refresh=37;
            var changed=InternetSetNotification(IntPtr.Zero,settingsChanged,IntPtr.Zero,0);
            var refreshed=InternetSetNotification(IntPtr.Zero,refresh,IntPtr.Zero,0);
            return set&&changed&&refreshed;
        }
        finally
        {
            foreach(var buffer in owned)if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);
            Marshal.FreeHGlobal(memory);
        }
    }

    private static bool TryRead(uint flagOption,out UserProxySnapshot? snapshot)
    {
        snapshot=null;
        uint[] ids=[flagOption,ProxyServer,ProxyBypass,AutoConfigUrl];
        var optionSize=Marshal.SizeOf<Option>();
        var memory=Marshal.AllocHGlobal(checked(optionSize*ids.Length));
        try
        {
            for(var i=0;i<ids.Length;i++)
                Marshal.StructureToPtr(new Option{Id=ids[i]},IntPtr.Add(memory,checked(i*optionSize)),false);
            var list=new OptionList{Size=(uint)Marshal.SizeOf<OptionList>(),Count=(uint)ids.Length,Options=memory};
            var length=list.Size;
            if(!InternetQueryOption(IntPtr.Zero,PerConnectionOption,ref list,ref length))return false;
            if(list.Count!=ids.Length || list.Options!=memory)return false;
            var flags=Marshal.PtrToStructure<Option>(memory).Value.Dword;
            string? ReadString(int index)
            {
                var value=Marshal.PtrToStructure<Option>(IntPtr.Add(memory,index*optionSize)).Value.String;
                return value==IntPtr.Zero?null:Marshal.PtrToStringUni(value);
            }
            var value=new UserProxySnapshot((UserProxyFlags)flags,ReadString(1),ReadString(2),ReadString(3));
            if(!value.IsSane)return false;
            snapshot=value;
            return true;
        }
        finally
        {
            // WinINet allocates strings returned by InternetQueryOption.
            // Free each initialized non-null string even after partial failure.
            for(var i=1;i<ids.Length;i++)
            {
                var value=Marshal.PtrToStructure<Option>(IntPtr.Add(memory,i*optionSize)).Value.String;
                if(value!=IntPtr.Zero)_=GlobalFree(value);
            }
            Marshal.FreeHGlobal(memory);
        }
    }
}
