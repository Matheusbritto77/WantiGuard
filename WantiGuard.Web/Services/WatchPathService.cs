using System.Collections.Concurrent;
using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class WatchPathService : IDisposable
{
    private readonly object _sync = new();
    private readonly SecurityStateStore _stateStore;
    private readonly ScanQueue _scanQueue;
    private readonly ILogger<WatchPathService> _logger;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastQueuedAt = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);

    public WatchPathService(
        SecurityStateStore stateStore,
        ScanQueue scanQueue,
        ILogger<WatchPathService> logger)
    {
        _stateStore = stateStore;
        _scanQueue = scanQueue;
        _logger = logger;
    }

    public void Initialize(IEnumerable<string> paths)
    {
        foreach (var path in paths.Where(p => !string.IsNullOrWhiteSpace(p)))
        {
            if (!TryAddPath(path, out var error))
            {
                _logger.LogWarning("Falha ao adicionar watch path {Path}. {Error}", path, error);
            }
        }
    }

    public IReadOnlyList<string> GetPaths()
    {
        return _stateStore.GetWatchPaths();
    }

    public bool TryAddPath(string inputPath, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(inputPath))
        {
            error = "Path vazio.";
            return false;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(inputPath.Trim());
        }
        catch (Exception ex)
        {
            error = $"Path invalido: {ex.Message}";
            return false;
        }

        if (!Directory.Exists(normalizedPath))
        {
            error = "Diretorio nao encontrado.";
            return false;
        }

        lock (_sync)
        {
            if (_watchers.ContainsKey(normalizedPath))
            {
                error = "Path ja monitorado.";
                return false;
            }

            var watcher = new FileSystemWatcher(normalizedPath)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.CreationTime | NotifyFilters.LastWrite | NotifyFilters.Attributes
            };

            watcher.Created += HandleFileChanged;
            watcher.Changed += HandleFileChanged;
            watcher.Renamed += HandleFileRenamed;
            watcher.Error += HandleWatcherError;
            watcher.EnableRaisingEvents = true;

            _watchers[normalizedPath] = watcher;
            _stateStore.AddWatchPath(normalizedPath);
        }

        _stateStore.AddAlert(new AlertRecord(
            Timestamp: DateTimeOffset.UtcNow,
            Severity: AlertSeverity.Info,
            Source: "watcher",
            Title: "Nova pasta monitorada",
            Details: normalizedPath));

        return true;
    }

    public bool TryRemovePath(string inputPath, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(inputPath))
        {
            error = "Path vazio.";
            return false;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(inputPath.Trim());
        }
        catch (Exception ex)
        {
            error = $"Path invalido: {ex.Message}";
            return false;
        }

        lock (_sync)
        {
            if (!_watchers.TryGetValue(normalizedPath, out var watcher))
            {
                error = "Path nao estava monitorado.";
                return false;
            }

            watcher.Dispose();
            _watchers.Remove(normalizedPath);
            _stateStore.RemoveWatchPath(normalizedPath);
        }

        return true;
    }

    private void HandleFileChanged(object sender, FileSystemEventArgs eventArgs)
    {
        QueueWatchTriggeredScan(eventArgs.FullPath);
    }

    private void HandleFileRenamed(object sender, RenamedEventArgs eventArgs)
    {
        QueueWatchTriggeredScan(eventArgs.FullPath);
    }

    private void QueueWatchTriggeredScan(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || Directory.Exists(filePath))
        {
            return;
        }

        var normalizedPath = Path.GetFullPath(filePath);
        var now = DateTimeOffset.UtcNow;
        var lastQueued = _lastQueuedAt.GetOrAdd(normalizedPath, now);

        if ((now - lastQueued).TotalSeconds < 2)
        {
            return;
        }

        _lastQueuedAt[normalizedPath] = now;

        var job = new ScanJob
        {
            Id = Guid.NewGuid(),
            Type = ScanType.FileSystem,
            Target = normalizedPath,
            Status = ScanJobStatus.Queued,
            ProgressPercent = 0,
            Message = "Arquivo alterado detectado por watcher.",
            CreatedAt = DateTimeOffset.UtcNow
        };

        _stateStore.AddOrUpdateJob(job);
        _scanQueue.QueueAsync(new ScanRequest(job.Id, ScanType.FileSystem, normalizedPath));
    }

    private void HandleWatcherError(object sender, ErrorEventArgs eventArgs)
    {
        _logger.LogError(eventArgs.GetException(), "Erro no watcher de arquivo.");
        _stateStore.AddAlert(new AlertRecord(
            Timestamp: DateTimeOffset.UtcNow,
            Severity: AlertSeverity.Medium,
            Source: "watcher",
            Title: "Watcher reportou erro",
            Details: eventArgs.GetException().Message));
    }

    public void Dispose()
    {
        lock (_sync)
        {
            foreach (var watcher in _watchers.Values)
            {
                watcher.Dispose();
            }

            _watchers.Clear();
        }
    }
}
