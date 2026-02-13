namespace WantiGuard.Web.Models;

public sealed record ScanStartRequest(ScanType Type, string? Target);
