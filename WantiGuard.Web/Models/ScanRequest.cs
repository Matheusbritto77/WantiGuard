namespace WantiGuard.Web.Models;

public sealed record ScanRequest(Guid JobId, ScanType Type, string? Target);
