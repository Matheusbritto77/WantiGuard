namespace WantiGuard.Web.Models;

public sealed class ScanJob
{
    public required Guid Id { get; init; }

    public required ScanType Type { get; init; }

    public string? Target { get; set; }

    public ScanJobStatus Status { get; set; }

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset? StartedAt { get; set; }

    public DateTimeOffset? CompletedAt { get; set; }

    public int ProgressPercent { get; set; }

    public string Message { get; set; } = string.Empty;

    public ScanJob Clone()
    {
        return new ScanJob
        {
            Id = Id,
            Type = Type,
            Target = Target,
            Status = Status,
            CreatedAt = CreatedAt,
            StartedAt = StartedAt,
            CompletedAt = CompletedAt,
            ProgressPercent = ProgressPercent,
            Message = Message
        };
    }
}
