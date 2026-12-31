using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Ma.Vpn.Desktop;

// Candidate process provider for the separately reviewed standard-library
// Ed25519 helper. No production pin or installed package exists; no GUI,
// broker or service integration. No argv/environment proof data, search
// path fallback, signature implementation of our own, or helper diagnostics.
internal sealed class ManagedEd25519ProcessVerifier
{
    // Deliberately unset until exact independent signed/reviewed helper
    // package bytes have been authorized. Never read a hash supplied by
    // the UI, registry, adjacent mutable file or verifier response.
    private static readonly string? PublishedWindowsX64Sha256=null;
    private const int PublicKeyBytes=32,SignatureBytes=64,MaximumMessageBytes=2089,MaximumHelperBytes=16*1024*1024;
    private static readonly TimeSpan VerifyDeadline=TimeSpan.FromSeconds(5);
    private static readonly byte[] FrameMagic=Encoding.ASCII.GetBytes("MAVPNED1");
    private static readonly byte[] SuccessVerdict=Encoding.ASCII.GetBytes("OK\n");
    private readonly string executable,expectedSha256;
    private readonly string? programFiles;
    private readonly bool fixture;
    private int inFlight;
    private static int unconfirmedExit;

    private ManagedEd25519ProcessVerifier(string path,string pin,string? protectedRoot,bool testFixture)
    {executable=path;expectedSha256=pin;programFiles=protectedRoot;fixture=testFixture;}

    internal static ManagedEd25519ProcessVerifier? TryCreatePublished()
    {
        if(!OperatingSystem.IsWindows()||RuntimeInformation.OSArchitecture!=Architecture.X64||
           RuntimeInformation.ProcessArchitecture!=Architecture.X64||
           !FullDeviceServiceIdentityPolicy.ValidSha256(PublishedWindowsX64Sha256))return null;
        try
        {
            var root=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if(!CanonicalPath(root)||!DrivePath(root))return null;
            // Do not put extra artifacts in the fixed service directory.
            var path=Path.Combine(root,"Ma.VPN","FullDeviceVerifier","mavpn-ed25519-verify.exe");
            return new(path,PublishedWindowsX64Sha256!,root,false);
        }
        catch(Exception){return null;}
    }

#if MAVPN_ED25519_VERIFIER_TESTS
    // Compiled exclusively into the test executable, never the desktop.
    // The test runner supplies known fixture bytes in its private directory.
    internal static ManagedEd25519ProcessVerifier? CreateTestFixture(string exactPath,string independentlyComputedPin)
    {
        if((!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())||
           !CanonicalPath(exactPath)||!FullDeviceServiceIdentityPolicy.ValidSha256(independentlyComputedPin)||
           (OperatingSystem.IsWindows()&&!DrivePath(exactPath)))return null;
        return new(exactPath,independentlyComputedPin,null,true);
    }
#endif

    private static bool CanonicalPath(string path)
    {
        try{return Path.IsPathFullyQualified(path)&&string.Equals(Path.GetFullPath(path),path,
            OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal);}
        catch(Exception){return false;}
    }
    private static bool DrivePath(string path)=>Path.GetPathRoot(path) is {Length:3} root&&
        char.IsAsciiLetter(root[0])&&root[1]==':'&&root[2]=='\\';

    // Matches the candidate health policy's injected verifier delegate.
    // Bound the caller even if an OS file/start/exit operation is blocked.
    // The worker retains the verified file handles and clears input until
    // the original helper exits or is killed; no second queued invocation.
    internal bool Verify(ReadOnlySpan<byte> publicKey,ReadOnlySpan<byte> message,ReadOnlySpan<byte> signature)
    {
        if(publicKey.Length!=PublicKeyBytes||signature.Length!=SignatureBytes||
           message.Length is 0 or >MaximumMessageBytes||Volatile.Read(ref unconfirmedExit)!=0||
           Interlocked.CompareExchange(ref inFlight,1,0)!=0)return false;
        byte[] frame=new byte[12+PublicKeyBytes+SignatureBytes+message.Length];
        FrameMagic.CopyTo(frame,0);
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(8,4),(uint)message.Length);
        publicKey.CopyTo(frame.AsSpan(12,PublicKeyBytes));
        signature.CopyTo(frame.AsSpan(12+PublicKeyBytes,SignatureBytes));
        message.CopyTo(frame.AsSpan(12+PublicKeyBytes+SignatureBytes));
        var startedAt=Stopwatch.GetTimestamp();
        var deadline=new CancellationTokenSource(VerifyDeadline);
        var token=deadline.Token;
        Task<bool>? work=null;
        try
        {
            work=Task.Run(async()=>{
                try{return await VerifyCoreAsync(frame,token).ConfigureAwait(false);}
                catch(Exception){return false;}
                finally
                {
                    CryptographicOperations.ZeroMemory(frame);
                    deadline.Dispose();
                    Volatile.Write(ref inFlight,0);
                }
            },CancellationToken.None);
            // An uninterruptible native call may finish later, but can never
            // produce accepted evidence after this outward deadline.
            return work.WaitAsync(token).GetAwaiter().GetResult()&&!token.IsCancellationRequested&&
                Stopwatch.GetElapsedTime(startedAt)<VerifyDeadline&&Volatile.Read(ref unconfirmedExit)==0;
        }
        catch(Exception)
        {
            if(work is null)
            {CryptographicOperations.ZeroMemory(frame);deadline.Dispose();Volatile.Write(ref inFlight,0);}
            return false;
        }
    }

    private async Task<bool> VerifyCoreAsync(byte[] frame,CancellationToken token)
    {
        if(token.IsCancellationRequested)return false;
        using var locked=OpenLockedArtifact();
        if(locked is null||token.IsCancellationRequested)return false;
        var binary=locked.Binary;
        if(binary.Length<=0||binary.Length>MaximumHelperBytes||
           !CryptographicOperations.FixedTimeEquals(SHA256.HashData(binary),Convert.FromHexString(expectedSha256))||
           token.IsCancellationRequested)return false;
        // Exact absolute executable, protected current directory, no shell,
        // argv or inherited environment. All bounded bytes travel only
        // over a private redirected stdin that is closed after the frame.
        var start=new ProcessStartInfo(executable)
        {
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,
            RedirectStandardOutput=true,RedirectStandardError=true,
            StandardInputEncoding=new UTF8Encoding(false),WorkingDirectory=Path.GetDirectoryName(executable)!
        };
        start.Environment.Clear();
        using var child=new Process{StartInfo=start};
        bool started=false;
        try
        {
            token.ThrowIfCancellationRequested();
            started=child.Start();
            if(!started||token.IsCancellationRequested)return false;
            var stdout=ReadBoundedAsync(child.StandardOutput.BaseStream,SuccessVerdict.Length,token);
            var stderr=ReadBoundedAsync(child.StandardError.BaseStream,0,token);
            var input=SendFrameAsync(child.StandardInput.BaseStream,frame,token);
            var exit=child.WaitForExitAsync(token);
            await Task.WhenAll(stdout,stderr,input,exit).ConfigureAwait(false);
            return !token.IsCancellationRequested&&child.HasExited&&child.ExitCode==0&&
                stdout.Result is {} verdict&&verdict.AsSpan().SequenceEqual(SuccessVerdict)&&stderr.Result is {Length:0};
        }
        catch(Exception){return false;}
        finally
        {
            // Kill only the child instance we created. On a timeout,
            // do not release Windows path/byte locks while the child is
            // still alive. The caller has an independent bounded wait;
            // leave this worker and its gate locked if OS cleanup stalls.
            if(started)
            {
                bool confirmed=false;
                try
                {
                    if(!child.HasExited)
                    {
                        try{child.Kill(entireProcessTree:true);}catch(Exception){}
                    }
                    // If termination was denied, keep the exact handle
                    // and worker until independent process exit. If even
                    // observation fails, refuse all new verifier work and
                    // keep the Windows artifact locks for this host process.
                    await child.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                    confirmed=child.HasExited;
                }
                catch(Exception){}
                if(!confirmed)
                {
                    locked.RetainOnUnconfirmedExit();
                    Volatile.Write(ref unconfirmedExit,1);
                }
            }
        }
    }

    private static async Task SendFrameAsync(Stream input,byte[] frame,CancellationToken token)
    {
        using(input)
        {
            await input.WriteAsync(frame.AsMemory(),token).ConfigureAwait(false);
            await input.FlushAsync(token).ConfigureAwait(false);
        } // exact EOF, no text writer and no extra byte
    }
    private static async Task<byte[]?> ReadBoundedAsync(Stream stream,int max,CancellationToken token)
    {
        var buffer=new byte[max+1];
        int offset=0;
        while(offset<=max)
        {
            var n=await stream.ReadAsync(buffer.AsMemory(offset),token).ConfigureAwait(false);
            if(n==0)return buffer.AsSpan(0,offset).ToArray();
            offset+=n;
        }
        return null;
    }

    private LockedArtifact? OpenLockedArtifact()
    {
        if(OperatingSystem.IsWindows())return WindowsArtifact.Open(executable,programFiles,fixture);
#if MAVPN_ED25519_VERIFIER_TESTS
        // Linux is a private test harness only; Unix file sharing cannot
        // establish the Windows anti-replacement release guarantee.
        if(OperatingSystem.IsLinux()&&fixture)
        {
            for(DirectoryInfo? d=new(Path.GetDirectoryName(executable)!);d is not null;d=d.Parent)
                if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0||d.LinkTarget is not null)return null;
            var info=new FileInfo(executable);
            if(!info.Exists||info.LinkTarget is not null||(info.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)return null;
            return new LockedArtifact(new FileStream(executable,FileMode.Open,FileAccess.Read,FileShare.Read),[]);
        }
#endif
        return null;
    }

    private sealed class LockedArtifact(FileStream binary,List<SafeFileHandle> dirs):IDisposable
    {
        internal FileStream Binary {get;}=binary;
        private static readonly List<LockedArtifact> Unconfirmed=[];
        private bool retained;
        internal void RetainOnUnconfirmedExit()
        {
            lock(Unconfirmed){retained=true;Unconfirmed.Add(this);}
        }
        public void Dispose()
        {
            if(retained)return;
            Binary.Dispose();
            for(var i=dirs.Count-1;i>=0;i--)dirs[i].Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    private static class WindowsArtifact
    {
        private const uint ReadControl=0x20000,FileReadAttributes=0x80,GenericRead=0x80000000;
        private const uint FileShareRead=1,FileShareWrite=2,OpenExisting=3;
        private const uint BackupSemantics=0x02000000,OpenReparsePoint=0x00200000,Directory=0x10,Reparse=0x400;
        private const uint FileMutation=0x10000|0x40000|0x80000|0x02000000|0x10000000|0x40000000|0x2|0x4|0x10|0x40|0x100;
        private const uint AncestorMutation=FileMutation&~0x6u;
        private const int MaxPathChars=32767,MaxSecurityBytes=65536;
        private static readonly string[] TrustedOwners=["S-1-5-18","S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTag{internal uint Attributes,Tag;}
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes,CreationLow,CreationHigh,AccessLow,AccessHigh,WriteLow,WriteHigh,Volume,
                SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int infoClass,out AttributeTag info,uint size);
        [DllImport("kernel32.dll",SetLastError=true)]
        [return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle,out FileInformation info);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle,StringBuilder path,uint chars,uint flags);
        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityInfo(SafeHandle handle,int objectType,uint information,out IntPtr owner,out IntPtr group,
            out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr pointer);

        internal static LockedArtifact? Open(string path,string? protectedRoot,bool testFixture)
        {
            if(!CanonicalPath(path)||!DrivePath(path)||(!testFixture&&protectedRoot is null))return null;
            var held=new List<SafeFileHandle>();
            SafeFileHandle? file=null;
            FileStream? stream=null;
            try
            {
                var chain=new Stack<string>();
                for(DirectoryInfo? dir=new(Path.GetDirectoryName(path)!);dir is not null;dir=dir.Parent)chain.Push(dir.FullName);
                bool strict=false;
                while(chain.TryPop(out var dir))
                {
                    if(string.Equals(dir,protectedRoot,StringComparison.OrdinalIgnoreCase))strict=true;
                    // The dedicated separate install directory and binary
                    // must have their own protected DACL, not a mutable
                    // inherited policy. Normal ancestors are checked for
                    // effective non-trusted mutation instead.
                    var dedicated=string.Equals(dir,Path.GetDirectoryName(path),StringComparison.OrdinalIgnoreCase);
                    var h=OpenPath(dir,true,strict?FileMutation:AncestorMutation,!testFixture,dedicated);
                    if(h is null)return null;
                    held.Add(h);
                }
                if(!testFixture&&!strict)return null;
                file=OpenPath(path,false,FileMutation,!testFixture,true);
                if(file is null)return null;
                stream=new FileStream(file,FileAccess.Read);
                file=null;
                var result=new LockedArtifact(stream,held);
                stream=null;held=[];
                return result;
            }
            finally
            {
                stream?.Dispose();file?.Dispose();
                for(var i=held.Count-1;i>=0;i--)held[i].Dispose();
            }
        }
        private static SafeFileHandle? OpenPath(string path,bool directory,uint mutation,bool verifyAcl,bool requireProtected)
        {
            // Directory handles omit delete sharing. The binary handle
            // omits both write and delete sharing until process cleanup.
            var h=CreateFile(path,directory?FileReadAttributes|ReadControl:GenericRead|ReadControl,
                directory?FileShareRead|FileShareWrite:FileShareRead,IntPtr.Zero,OpenExisting,
                OpenReparsePoint|(directory?BackupSemantics:0),IntPtr.Zero);
            bool accepted=false;
            try
            {
                if(h.IsInvalid||!GetFileInformationByHandleEx(h,9,out var info,(uint)Marshal.SizeOf<AttributeTag>())||
                    ((info.Attributes&Directory)!=0)!=directory||(info.Attributes&Reparse)!=0||info.Tag!=0||
                    (!directory&&(!GetFileInformationByHandle(h,out var basic)||basic.Links!=1)))return null;
                var actual=new StringBuilder(MaxPathChars);
                uint length=GetFinalPathNameByHandle(h,actual,(uint)actual.Capacity,0);
                if(length==0||length>=actual.Capacity||!string.Equals(actual.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase)||
                    (verifyAcl&&!SecurityMatches(h,mutation,requireProtected)))return null;
                accepted=true;return h;
            }
            finally{if(!accepted)h.Dispose();}
        }
        private static bool SecurityMatches(SafeHandle handle,uint mutation,bool requireProtected)
        {
            IntPtr descriptor=IntPtr.Zero;
            try
            {
                if(GetSecurityInfo(handle,1,5,out _,out _,out _,out _,out descriptor)!=0||descriptor==IntPtr.Zero)return false;
                var size=GetSecurityDescriptorLength(descriptor);
                if(size<20||size>MaxSecurityBytes)return false;
                var bytes=new byte[size];Marshal.Copy(descriptor,bytes,0,(int)size);
                var sd=new RawSecurityDescriptor(bytes,0);
                if(sd.Owner is null||!TrustedOwners.Contains(sd.Owner.Value,StringComparer.Ordinal)||
                   (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
                   (requireProtected&&(sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)||
                   sd.DiscretionaryAcl is not {} acl)return false;
                foreach(GenericAce entry in acl)
                {
                    if((entry.AceFlags&AceFlags.InheritOnly)!=0)continue;
                    if(entry is not CommonAce ace||ace.IsCallback||
                       ace.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))return false;
                    if(ace.AceQualifier==AceQualifier.AccessAllowed&&((uint)ace.AccessMask&mutation)!=0&&
                       !TrustedOwners.Contains(ace.SecurityIdentifier.Value,StringComparer.Ordinal))return false;
                }
                return true;
            }
            finally{if(descriptor!=IntPtr.Zero)LocalFree(descriptor);}
        }
    }
}
