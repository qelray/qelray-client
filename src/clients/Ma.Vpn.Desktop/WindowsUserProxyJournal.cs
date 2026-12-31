using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ma.Vpn.Desktop;

// Protected, current-user recovery state in a separate directory from the
// managed VPN identity. Holding the private exclusive lock serializes
// cooperating app instances. Hostile same-user code remains out of scope.
// No system proxy, endpoint, or connection is changed by this journal.
[SupportedOSPlatform("windows")]
internal sealed class WindowsUserProxyJournal : IUserProxyJournal, IDisposable
{
    private readonly FileStream heldLock;
    private readonly string path,directory,scope;
    private bool disposed;
    private static readonly JsonSerializerOptions Strict=new(){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};

    internal WindowsUserProxyJournal(string directory)
    {
        if(!Path.IsPathFullyQualified(directory))throw new IOException("Private proxy recovery path unavailable.");
        using var identity=WindowsIdentity.GetCurrent();
        scope=identity.User?.Value??throw new IOException("Current user unavailable.");
        this.directory=directory;
        path=Path.Combine(directory,"proxy-ownership.dat");
        heldLock=WindowsManagedIdentity.OpenLock(directory);
    }
    internal static WindowsUserProxyJournal OpenDefault()=>new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MaVPN.SystemProxyState"));
    internal string OwnerScope=>scope;

    private bool Valid(UserProxyOwnership? value)=>value is not null &&
        SystemProxyOwnership.DecideRecovery(scope,value.SessionId,value,value.Applied)==UserProxyRecovery.RestorePrevious;

    public bool TryLoad(out UserProxyOwnership? ownership)
    {
        ownership=null;
        if(disposed)return false;
        try
        {
            WindowsManagedIdentity.CheckPrivate(new DirectoryInfo(directory));
            var info=new FileInfo(path);
            if(!info.Exists&&info.LinkTarget is null)return true;
            WindowsManagedIdentity.CheckPrivate(info);
            using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(stream.Length is <1 or >8192)return false;
            var encrypted=new byte[(int)stream.Length];
            stream.ReadExactly(encrypted);
            try
            {
                var plain=WindowsManagedIdentity.Transform(encrypted,false);
                try
                {
                    var value=JsonSerializer.Deserialize<UserProxyOwnership>(plain,Strict);
                    if(!Valid(value))return false;
                    ownership=value;
                    return true;
                }
                finally{CryptographicOperations.ZeroMemory(plain);}
            }
            finally{CryptographicOperations.ZeroMemory(encrypted);}
        }
        catch(Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or CryptographicException)
        {return false;}
    }

    public bool TryCreate(UserProxyOwnership ownership)
    {
        if(disposed||!Valid(ownership)||!TryLoad(out var current)||current is not null)return false;
        var temp=Path.Combine(directory,"proxy-ownership-"+Guid.NewGuid().ToString("N")+".tmp");
        byte[]? plain=null,encrypted=null;
        try
        {
            plain=JsonSerializer.SerializeToUtf8Bytes(ownership,Strict);
            // Existing shared CurrentUser DPAPI helper has an 8192-byte
            // bound. Refuse an oversized snapshot before any settings write.
            if(plain.Length>6000)return false;
            encrypted=WindowsManagedIdentity.Transform(plain,true);
            using(var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,
                bufferSize:4096,FileOptions.WriteThrough))
            {
                output.Write(encrypted);
                output.Flush(true);
            }
            WindowsManagedIdentity.CheckPrivate(new FileInfo(temp));
            File.Move(temp,path,overwrite:false);
            WindowsManagedIdentity.CheckPrivate(new FileInfo(path));
            return TryLoad(out var readback)&&readback==ownership;
        }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or JsonException or CryptographicException)
        {return false;}
        finally
        {
            if(plain is not null)CryptographicOperations.ZeroMemory(plain);
            if(encrypted is not null)CryptographicOperations.ZeroMemory(encrypted);
            // Only our uniquely named temporary record may be cleaned up.
            try{if(File.Exists(temp))File.Delete(temp);}catch(IOException){}catch(UnauthorizedAccessException){}
        }
    }

    public bool TryRemove(UserProxyOwnership ownership)
    {
        if(disposed||!Valid(ownership)||!TryLoad(out var current)||current!=ownership)return false;
        try
        {
            WindowsManagedIdentity.CheckPrivate(new FileInfo(path));
            File.Delete(path);
            return TryLoad(out var remaining)&&remaining is null;
        }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException){return false;}
    }

    public void Dispose()
    {
        if(disposed)return;
        disposed=true;
        heldLock.Dispose();
    }
}
