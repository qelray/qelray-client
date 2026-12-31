using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Ma.Vpn.Desktop;

// Authenticated, bounded local IPC. The fixture retains the explicit
// trusted-process overload; the actual service path accepts only a held,
// SCM-verified controller identity and the fixed service pipe. PID or
// pipe name from UI input is not authority.
[SupportedOSPlatform("windows")]
internal static class WindowsBrokerPipe
{
    internal sealed record Reply(string Connection, string? Region);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    internal static async Task<Reply?> ExchangeAsync(WindowsFullDeviceServiceHandle trustedController,
        ManagedDeviceSession.BrokerEnvelope envelope,CancellationToken token)
    {
        if(!OperatingSystem.IsWindows() || !trustedController.IsTrusted())return null;
        return await ExchangeCoreAsync(trustedController.ProcessId,ManagedFullDeviceAuthorization.PipeName,
            trustedController.IsTrusted,envelope,token);
    }

    // Existing native controlled fixture. The caller must independently
    // pin the exact trusted fixture and hold the original process object.
    // The full-device service never takes this fixture-only PID/name path.
    internal static async Task<Reply?> ExchangeAsync(Process trustedController,string localName,
        ManagedDeviceSession.BrokerEnvelope envelope,CancellationToken token)
    {
        if(!OperatingSystem.IsWindows())return null;
        try
        {
            // Accessing SafeHandle keeps this process object tied to the
            // original native process, preventing PID reuse during exchange.
            var handle=trustedController.SafeHandle;
            if(handle.IsClosed || handle.IsInvalid || trustedController.HasExited)return null;
            var expected=(uint)trustedController.Id;
            var reply=await ExchangeCoreAsync(expected,localName,
                ()=>!handle.IsClosed && !handle.IsInvalid && !trustedController.HasExited,envelope,token);
            GC.KeepAlive(handle);
            return reply;
        }
        catch(Exception ex) when(ex is IOException or InvalidOperationException or UnauthorizedAccessException or
            OperationCanceledException or System.ComponentModel.Win32Exception or JsonException)
        {return null;}
    }

    private static async Task<Reply?> ExchangeCoreAsync(uint expected,string localName,Func<bool> identityMatches,
        ManagedDeviceSession.BrokerEnvelope envelope,CancellationToken token)
    {
        const string prefix="MaVPN.Controller.";
        if(expected==0 || !localName.StartsWith(prefix,StringComparison.Ordinal) ||
            localName.Length<prefix.Length+8 || localName.Length>90 ||
            localName[prefix.Length..].Any(c=>!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-')) ||
            envelope.Operation is not ("status" or "lease") || envelope.DeviceId==Guid.Empty ||
            envelope.Counter<=0 || envelope.Proof.Length!=86 || token.IsCancellationRequested)return null;
        byte[]? request=null;
        byte[] response=new byte[513];
        try
        {
            if(!identityMatches())return null;
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var pipe=new NamedPipeClientStream(".",localName,PipeDirection.InOut,
                PipeOptions.Asynchronous,TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(timeout.Token);
            // Confirm the server process before writing the signed request,
            // then again after the response. For the actual service the
            // callback also rechecks SCM service configuration/state/PID.
            if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out var actual) ||
                actual!=expected || !identityMatches())return null;
            pipe.ReadMode=PipeTransmissionMode.Message;
            request=JsonSerializer.SerializeToUtf8Bytes(new {
                operation=envelope.Operation,deviceId=envelope.DeviceId.ToString("D"),
                counter=envelope.Counter,proof=envelope.Proof
            });
            if(request.Length>512)return null;
            await pipe.WriteAsync(request,timeout.Token);
            await pipe.FlushAsync(timeout.Token);
            var total=0;
            do
            {
                var count=await pipe.ReadAsync(response.AsMemory(total),timeout.Token);
                if(count==0)return null;
                total+=count;
                if(total>512)return null;
            }while(!pipe.IsMessageComplete);
            if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out actual) ||
                actual!=expected || !identityMatches() || timeout.IsCancellationRequested)return null;
            return ParseReply(response.AsMemory(0,total),envelope.Operation);
        }
        catch(Exception ex) when(ex is IOException or InvalidOperationException or UnauthorizedAccessException or
            OperationCanceledException or System.ComponentModel.Win32Exception or JsonException)
        {return null;}
        finally
        {
            if(request is not null)System.Security.Cryptography.CryptographicOperations.ZeroMemory(request);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(response);
        }
    }

    internal static Reply? ParseReply(ReadOnlyMemory<byte> data,string operation)
    {
        if(data.Length is 0 or >512 || operation is not ("status" or "lease"))return null;
        try
        {
            using var document=JsonDocument.Parse(data);
            if(document.RootElement.ValueKind!=JsonValueKind.Object)return null;
            string? connection=null,region=null;
            var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(var field in document.RootElement.EnumerateObject())
            {
                if(!seen.Add(field.Name)||field.Value.ValueKind!=JsonValueKind.String)return null;
                switch(field.Name)
                {
                    case "connection":connection=field.Value.GetString();break;
                    case "region":region=field.Value.GetString();break;
                    default:return null;
                }
            }
            if(connection=="unavailable" && operation=="status" && seen.Count==1)return new(connection,null);
            if(region is not {Length:2} || region.Any(c=>c is <'A' or >'Z') || seen.Count!=2)return null;
            if(operation=="status" && connection is "ready" or "pending")return new(connection,region);
            if(operation=="lease" && connection=="lease-accepted")return new(connection,region);
            return null;
        }
        catch(JsonException){return null;}
    }
}
