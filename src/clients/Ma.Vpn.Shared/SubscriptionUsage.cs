namespace Ma.Vpn.Desktop;

internal sealed record UsageBreakdown(long Measured, long Interrupted, long Credited);

internal sealed record SubscriptionUsage(long Committed, long Held, long Available, UsageBreakdown? Breakdown)
{
    internal static SubscriptionUsage? Read(Subscription data, DateTimeOffset now)
    {
        if (data.Current is not { Bytes: > 0 } plan || data.ResetsAt is not DateTimeOffset reset || reset <= now ||
            data.CommittedBytes is not long committed || committed < 0 || committed > plan.Bytes ||
            data.ReservedBytes is not long held || held < 0 || held > plan.Bytes - committed)
            return null;

        long available = plan.Bytes - committed - held;
        if (data.InterruptionBytes == null && data.CreditedBytes == null)
            return new SubscriptionUsage(committed, held, available, null);

        if (data.InterruptionBytes is not long interrupted || interrupted < 0 ||
            data.CreditedBytes is not long credited || credited < 0 || credited > interrupted)
            return null;

        // The server already applied the credit. Subtract the net deduction to avoid overflowing gross totals.
        long deduction = interrupted - credited;
        if (deduction > committed) return null;
        var detail = new UsageBreakdown(committed - deduction, interrupted, credited);
        return new SubscriptionUsage(committed, held, available, detail);
    }
}
