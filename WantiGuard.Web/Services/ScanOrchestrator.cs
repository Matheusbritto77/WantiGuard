using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class ScanOrchestrator
{
    private readonly SecurityStateStore _stateStore;
    private readonly ScanQueue _scanQueue;

    public ScanOrchestrator(SecurityStateStore stateStore, ScanQueue scanQueue)
    {
        _stateStore = stateStore;
        _scanQueue = scanQueue;
    }

    public Guid StartScan(ScanType type, string? target)
    {
        var job = new ScanJob
        {
            Id = Guid.NewGuid(),
            Type = type,
            Target = target,
            Status = ScanJobStatus.Queued,
            CreatedAt = DateTimeOffset.UtcNow,
            ProgressPercent = 0,
            Message = "Scan enfileirado."
        };

        _stateStore.AddOrUpdateJob(job);
        _scanQueue.QueueAsync(new ScanRequest(job.Id, type, target));
        return job.Id;
    }
}
