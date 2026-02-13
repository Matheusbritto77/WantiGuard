namespace WantiGuard.Web.Models;

public sealed record OverviewSnapshot(
    long FilesScanned,
    int Alerts,
    int ActiveProcesses,
    int Services,
    int OpenPorts,
    int ExternalConnections,
    int RunningJobs,
    int WatchPaths,
    TimeSpan Uptime
);
