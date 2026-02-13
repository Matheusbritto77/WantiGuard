using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class SecurityStateStore
{
    private readonly object _sync = new();
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;
    private readonly List<AlertRecord> _alerts = [];
    private readonly Dictionary<Guid, ScanJob> _scanJobs = [];
    private readonly HashSet<string> _watchPaths = new(StringComparer.OrdinalIgnoreCase);

    private List<ConnectionRecord> _connections = [];
    private List<ProcessRecord> _processes = [];
    private List<ServiceRecord> _services = [];
    private long _filesScanned;

    public void IncrementFilesScanned(int increment = 1)
    {
        if (increment <= 0)
        {
            return;
        }

        lock (_sync)
        {
            _filesScanned += increment;
        }
    }

    public void AddAlert(AlertRecord alert)
    {
        lock (_sync)
        {
            _alerts.Add(alert);
            if (_alerts.Count > 750)
            {
                _alerts.RemoveRange(0, _alerts.Count - 750);
            }
        }
    }

    public IReadOnlyList<AlertRecord> GetAlerts(int take)
    {
        take = Math.Clamp(take, 1, 500);
        lock (_sync)
        {
            return _alerts
                .OrderByDescending(a => a.Timestamp)
                .Take(take)
                .ToArray();
        }
    }

    public void AddOrUpdateJob(ScanJob job)
    {
        lock (_sync)
        {
            _scanJobs[job.Id] = job.Clone();
        }
    }

    public bool UpdateJob(Guid id, Action<ScanJob> update)
    {
        lock (_sync)
        {
            if (!_scanJobs.TryGetValue(id, out var job))
            {
                return false;
            }

            update(job);
            return true;
        }
    }

    public IReadOnlyList<ScanJob> GetJobs()
    {
        lock (_sync)
        {
            return _scanJobs.Values
                .OrderByDescending(j => j.CreatedAt)
                .Select(j => j.Clone())
                .ToArray();
        }
    }

    public void SetConnections(IEnumerable<ConnectionRecord> connections)
    {
        lock (_sync)
        {
            _connections = connections.ToList();
        }
    }

    public void SetProcesses(IEnumerable<ProcessRecord> processes)
    {
        lock (_sync)
        {
            _processes = processes.ToList();
        }
    }

    public void SetServices(IEnumerable<ServiceRecord> services)
    {
        lock (_sync)
        {
            _services = services.ToList();
        }
    }

    public IReadOnlyList<ConnectionRecord> GetConnections()
    {
        lock (_sync)
        {
            return _connections
                .OrderByDescending(c => c.IsExternal)
                .ThenBy(c => c.ProcessName)
                .ThenBy(c => c.RemoteAddress)
                .ToArray();
        }
    }

    public IReadOnlyList<ProcessRecord> GetProcesses()
    {
        lock (_sync)
        {
            return _processes
                .OrderByDescending(p => p.RiskScore)
                .ThenByDescending(p => p.WorkingSetMb)
                .ToArray();
        }
    }

    public IReadOnlyList<ServiceRecord> GetServices()
    {
        lock (_sync)
        {
            return _services
                .OrderBy(s => s.ServiceName, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
    }

    public bool AddWatchPath(string path)
    {
        lock (_sync)
        {
            return _watchPaths.Add(path);
        }
    }

    public bool RemoveWatchPath(string path)
    {
        lock (_sync)
        {
            return _watchPaths.Remove(path);
        }
    }

    public IReadOnlyList<string> GetWatchPaths()
    {
        lock (_sync)
        {
            return _watchPaths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
        }
    }

    public OverviewSnapshot GetOverview()
    {
        lock (_sync)
        {
            var openPorts = _connections
                .Where(c => string.Equals(c.State, "LISTEN", StringComparison.OrdinalIgnoreCase))
                .Select(c => $"{c.LocalAddress}:{c.LocalPort}")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            var externalConnections = _connections.Count(c => c.IsExternal);
            var runningJobs = _scanJobs.Values.Count(j => j.Status == ScanJobStatus.Running);

            return new OverviewSnapshot(
                FilesScanned: _filesScanned,
                Alerts: _alerts.Count,
                ActiveProcesses: _processes.Count,
                Services: _services.Count,
                OpenPorts: openPorts,
                ExternalConnections: externalConnections,
                RunningJobs: runningJobs,
                WatchPaths: _watchPaths.Count,
                Uptime: DateTimeOffset.UtcNow - _startedAt
            );
        }
    }
}
