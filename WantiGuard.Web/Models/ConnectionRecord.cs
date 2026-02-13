namespace WantiGuard.Web.Models;

public sealed record ConnectionRecord(
    int ProcessId,
    string ProcessName,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    bool IsExternal
);
