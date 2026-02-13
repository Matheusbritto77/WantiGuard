namespace WantiGuard.Web.Models;

public sealed record AlertRecord(
    DateTimeOffset Timestamp,
    AlertSeverity Severity,
    string Source,
    string Title,
    string Details
);
