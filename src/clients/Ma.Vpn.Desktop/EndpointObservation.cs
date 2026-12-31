using System.Text.Json;

namespace Ma.Vpn.Desktop;

// The four ordered measured stages are the only engine output accepted.
// Failure or an unknown stage terminates evidence; later results cannot
// claim success. Nothing includes endpoint addresses or credentials.
internal sealed class EndpointObservation
{
    internal IReadOnlyList<string> Stages {get;}
    private EndpointObservation(string[] stages)=>Stages=Array.AsReadOnly(stages);
    internal static EndpointObservation? ParseWire(ReadOnlySpan<byte> wire)
    {
        if(wire.Length!=4)return null;
        var stages=new string[4];
        bool stopped=false;
        for(var i=0;i<4;i++)
        {
            if(wire[i]>2||(stopped&&wire[i]!=0))return null;
            stages[i]=wire[i] switch {1=>"pass",2=>"fail",_=>"not-verified"};
            if(wire[i]!=1)stopped=true;
        }
        return new(stages);
    }
    internal static EndpointObservation? ParseFrame(JsonElement root,long expected)
    {
        if(root.ValueKind!=JsonValueKind.Object||root.EnumerateObject().Count()!=3||
            root.EnumerateObject().Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count()!=3||
            !root.TryGetProperty("state",out var state)||state.ValueKind!=JsonValueKind.String||state.GetString()!="endpoint-observation"||
            !root.TryGetProperty("sequence",out var seq)||seq.ValueKind!=JsonValueKind.Number||!seq.TryGetInt64(out var actual)||actual!=expected||expected<=0||
            !root.TryGetProperty("stages",out var stages)||stages.ValueKind!=JsonValueKind.Array||stages.GetArrayLength()!=4)return null;
        Span<byte> wire=stackalloc byte[4];
        int i=0;
        foreach(var stage in stages.EnumerateArray())
        {
            if(stage.ValueKind!=JsonValueKind.String)return null;
            wire[i++]=stage.GetString() switch {"pass"=>(byte)1,"fail"=>(byte)2,"not-verified"=>(byte)0,_=>(byte)255};
        }
        return ParseWire(wire);
    }
    internal bool AllPassed=>Stages.All(stage=>stage=="pass");
    // A routine, private, local health check is not a test report and cannot
    // authorize or renew a lease. Leave a margin before the hard deadline.
    internal static int HealthBudget(TimeSpan remaining)
    {
        if(remaining<=TimeSpan.Zero)return 0;
        int ms=(int)Math.Floor(Math.Min(ManagedTransportHealth.MaxProbeSeconds*1000,remaining.TotalMilliseconds-500));
        return ms>=2000?ms:0;
    }
    // Leave a margin for IPC and reporting; the parent and engine enforce
    // independent deadlines. Zero means no permission to invoke the engine.
    internal static int Budget(ManagedDeviceSession.EndpointProbePermit permit,Guid currentLease,TimeSpan remaining,DateTimeOffset now)
    {
        if(permit.TestId==Guid.Empty||permit.LeaseId==Guid.Empty||permit.LeaseId!=currentLease||permit.NextStage is <4 or >7||
            permit.Expires<=now||permit.Expires>now.AddSeconds(25)||remaining<=TimeSpan.Zero)return 0;
        var ms=(int)Math.Floor(Math.Min(20000,Math.Min(remaining.TotalMilliseconds,(permit.Expires-now).TotalMilliseconds)-500));
        return ms>=2000?ms:0;
    }
}
