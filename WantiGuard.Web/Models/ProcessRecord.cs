namespace WantiGuard.Web.Models;

public sealed record ProcessRecord(
    int ProcessId,
    string Name,
    string ExecutablePath,
    double WorkingSetMb,
    DateTimeOffset? StartTime,
    bool IsSuspicious,
    string? SuspicionReason,
    int RiskScore = 0,
    IReadOnlyList<string>? Findings = null
);
