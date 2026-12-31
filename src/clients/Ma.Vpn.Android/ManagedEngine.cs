using System.Globalization;
using System.Text;
using System.Text.Json;
using Ma.Vpn.Desktop;
using Process = Java.Lang.Process;

namespace Ma.Vpn.Mobile;

internal sealed record ManagedRun(ManagedDeviceSession Account, ManagedLease Lease);

internal sealed partial class AndroidEngine
{
    private static Process StartManaged(ManagedLease lease)
    {
        int ms = (int)lease.ValidFor.TotalMilliseconds;
        if (ms is < 1000 or > 60000 || lease.LeaseId == Guid.Empty) throw new InvalidDataException();
        return Start("serve-managed", ms.ToString(CultureInfo.InvariantCulture),
            lease.DeadlineMilliseconds.ToString(CultureInfo.InvariantCulture));
    }

    private static async Task<JsonDocument> ReadFrameAsync(StreamReader reader, CancellationToken token)
    {
        char[] frame = new char[1024];
        for (int i = 0; i < frame.Length; i++)
        {
            if (await reader.ReadAsync(frame.AsMemory(i, 1), token) != 1) throw new EndOfStreamException();
            if (frame[i] == '\n') return JsonDocument.Parse(frame.AsMemory(0, i));
        }
        throw new InvalidDataException();
    }

    private static async Task MaintainAsync(Process child, StreamReader reader, ManagedRun run, CancellationToken token)
    {
        using var active = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<int> exit = Task.Run(() => child.WaitFor());
        Task renewals = RenewAsync(child, reader, run, active.Token);
        try { await Task.WhenAny(exit, renewals); }
        finally
        {
            active.Cancel();
            Kill(child);
            await Task.WhenAll(exit, renewals);
        }
    }

    private static async Task RenewAsync(Process child, StreamReader reader, ManagedRun run, CancellationToken token)
    {
        ManagedLease current = run.Lease;
        long sequence = 1;
        while (true)
        {
            TimeSpan left = current.ValidFor;
            if (left <= TimeSpan.Zero) throw new IOException();
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(left);
            using CancellationTokenRegistration guard = budget.Token.Register(() => Kill(child));
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(5, left.TotalSeconds / 2)), budget.Token);
            if (!await run.Account.CheckAsync(budget.Token)) throw new IOException();
            if (!run.Account.ReadyToConnect)
            {
                if (run.Account.AssignedRegion != current.Region) throw new IOException();
                // A pending replacement must never extend the current signed deadline.
                await Task.Delay(TimeSpan.FromSeconds(1), budget.Token);
                continue;
            }
            ManagedLease? next = await run.Account.AcquireLeaseAsync(budget.Token);
            if (next is null || !next.CanReplace(current)) throw new IOException();
            string frame = next.RenewalFrame(sequence);
            await Task.Run(() => ExchangeAsync(child, reader, frame, budget.Token), budget.Token);
            budget.Token.ThrowIfCancellationRequested();
            if (!next.CanReplace(current)) throw new IOException();
            current = next;
            sequence = checked(sequence + 1);
        }
    }

    private static async Task ExchangeAsync(Process child, StreamReader reader, string frame, CancellationToken token)
    {
        Stream input = child.OutputStream ?? throw new IOException();
        await input.WriteAsync(Encoding.ASCII.GetBytes(frame + "\n"), token);
        await input.FlushAsync(token);
        using JsonDocument ack = await ReadFrameAsync(reader, token);
        if (ack.RootElement.GetProperty("state").GetString() != "renewed" ||
            ack.RootElement.GetProperty("sequence").GetInt64().ToString(CultureInfo.InvariantCulture) != frame.Split(' ')[1])
            throw new IOException();
    }
}
