using System.Diagnostics;
using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

namespace WantiGuard.Web.Background;

public sealed class ScanWorkerService : BackgroundService
{
    private readonly ScanQueue _scanQueue;
    private readonly SecurityStateStore _stateStore;
    private readonly FileRiskAnalyzer _fileRiskAnalyzer;
    private readonly MemoryThreatScanner _memoryThreatScanner;
    private readonly TcpConnectionInspector _tcpInspector;
    private readonly ThreatIntelService _threatIntelService;
    private readonly QuarantineService _quarantineService;
    private readonly IConfiguration _configuration;
    private readonly ILogger<ScanWorkerService> _logger;

    public ScanWorkerService(
        ScanQueue scanQueue,
        SecurityStateStore stateStore,
        FileRiskAnalyzer fileRiskAnalyzer,
        MemoryThreatScanner memoryThreatScanner,
        TcpConnectionInspector tcpInspector,
        ThreatIntelService threatIntelService,
        QuarantineService quarantineService,
        IConfiguration configuration,
        ILogger<ScanWorkerService> logger)
    {
        _scanQueue = scanQueue;
        _stateStore = stateStore;
        _fileRiskAnalyzer = fileRiskAnalyzer;
        _memoryThreatScanner = memoryThreatScanner;
        _tcpInspector = tcpInspector;
        _threatIntelService = threatIntelService;
        _quarantineService = quarantineService;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var request = await _scanQueue.DequeueAsync(stoppingToken);
            MarkJobRunning(request.JobId);

            try
            {
                switch (request.Type)
                {
                    case ScanType.FileSystem:
                        await ExecuteFileSystemScanAsync(request.JobId, request.Target, stoppingToken);
                        break;
                    case ScanType.ProcessMemory:
                        await ExecuteProcessScanAsync(request.JobId, stoppingToken);
                        break;
                    case ScanType.Network:
                        ExecuteNetworkScan(request.JobId);
                        break;
                }

                MarkJobCompleted(request.JobId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falha no job de scan {JobId}.", request.JobId);
                _stateStore.UpdateJob(request.JobId, job =>
                {
                    job.Status = ScanJobStatus.Failed;
                    job.CompletedAt = DateTimeOffset.UtcNow;
                    job.Message = $"Falhou: {ex.Message}";
                });

                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: AlertSeverity.High,
                    Source: "scan",
                    Title: "Scan falhou",
                    Details: $"Job {request.JobId}: {ex.Message}"));
            }
        }
    }

    private async Task ExecuteFileSystemScanAsync(Guid jobId, string? target, CancellationToken cancellationToken)
    {
        var files = ResolveTargetFiles(target).ToList();
        var quarantineThreshold = Math.Clamp(_configuration.GetValue<int?>("Quarantine:RiskThreshold") ?? 90, 50, 100);
        if (files.Count == 0)
        {
            _stateStore.UpdateJob(jobId, job =>
            {
                job.ProgressPercent = 100;
                job.Message = "Nenhum arquivo elegivel encontrado.";
            });
            return;
        }

        var threats = 0;
        var scanned = 0;
        var quarantined = 0;

        for (var index = 0; index < files.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var file = files[index];
            var scan = await _fileRiskAnalyzer.AnalyzeAsync(file, cancellationToken);
            if (scan is null)
            {
                continue;
            }

            scanned++;
            _stateStore.IncrementFilesScanned();

            if (scan.IsThreat || scan.RiskScore >= 60)
            {
                threats++;
                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: scan.RiskScore >= 80 ? AlertSeverity.High : AlertSeverity.Medium,
                    Source: "file-scan",
                    Title: "Arquivo suspeito identificado",
                    Details: $"{scan.Path} | Score: {scan.RiskScore} | Signed: {scan.IsSigned} | Motivos: {string.Join("; ", scan.Reasons)}"));

                if (scan.RiskScore >= quarantineThreshold)
                {
                    if (_quarantineService.TryQuarantine(scan.Path, scan.RiskScore, scan.Reasons, out var quarantinePath))
                    {
                        quarantined++;
                        _stateStore.AddAlert(new AlertRecord(
                            Timestamp: DateTimeOffset.UtcNow,
                            Severity: AlertSeverity.Critical,
                            Source: "file-scan",
                            Title: "Arquivo colocado em quarentena",
                            Details: $"{scan.Path} -> {quarantinePath}"));
                    }
                }
            }

            if (index % 20 == 0 || index == files.Count - 1)
            {
                var progress = (int)Math.Round((index + 1) * 100d / files.Count);
                _stateStore.UpdateJob(jobId, job =>
                {
                    job.ProgressPercent = progress;
                    job.Message = $"Escaneando arquivos ({index + 1}/{files.Count})";
                });
            }
        }

        _stateStore.UpdateJob(jobId, job =>
        {
            job.ProgressPercent = 100;
            job.Message = $"Scan finalizado. Arquivos: {scanned}. Suspeitos: {threats}. Quarentena: {quarantined}.";
        });
    }

    private async Task ExecuteProcessScanAsync(Guid jobId, CancellationToken cancellationToken)
    {
        var processes = Process.GetProcesses();
        var suspicious = 0;
        var moduleCount = 0;
        var riskThreshold = Math.Clamp(_configuration.GetValue<int?>("MemoryScanner:AlertRiskThreshold") ?? 55, 10, 100);

        foreach (var process in processes)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                var path = process.MainModule?.FileName ?? "<acesso-negado>";
                var memory = _memoryThreatScanner.AnalyzeProcess(process, path);
                moduleCount += memory.ModuleCount;

                FileScanResult? file = null;
                if (File.Exists(path) && (memory.RiskScore >= 35 || IsSuspiciousPath(path)))
                {
                    file = await _fileRiskAnalyzer.AnalyzeAsync(path, cancellationToken);
                }

                var combinedRisk = CombineRisk(memory.RiskScore, file?.RiskScore ?? 0, IsSuspiciousPath(path));
                if (combinedRisk >= riskThreshold)
                {
                    suspicious++;
                    _stateStore.AddAlert(new AlertRecord(
                        Timestamp: DateTimeOffset.UtcNow,
                        Severity: combinedRisk >= 85 ? AlertSeverity.High : AlertSeverity.Medium,
                        Source: "process-scan",
                        Title: "Processo com origem suspeita",
                        Details: $"{process.ProcessName} ({process.Id}) score {combinedRisk} em {path}."));
                }
            }
            catch
            {
                // Acesso restrito ou processo encerrado.
            }
            finally
            {
                process.Dispose();
            }
        }

        _stateStore.UpdateJob(jobId, job =>
        {
            job.ProgressPercent = 100;
            job.Message = $"Scan de processos finalizado. Processos: {processes.Length}. Modulos: {moduleCount}. Suspeitos: {suspicious}.";
        });

    }

    private void ExecuteNetworkScan(Guid jobId)
    {
        var connections = _tcpInspector.GetActiveConnections();
        _stateStore.SetConnections(connections);

        var external = connections.Count(c => c.IsExternal);
        var establishedExternal = connections.Count(c =>
            c.IsExternal &&
            string.Equals(c.State, "ESTABLISHED", StringComparison.OrdinalIgnoreCase));

        var oddPorts = new HashSet<int> { 1337, 4444, 5555, 6666, 8443, 31337 };
        var suspiciousConnections = connections
            .Where(c => c.IsExternal && (oddPorts.Contains(c.RemotePort) || _threatIntelService.IsBlockedRemote(c.RemoteAddress, c.RemotePort)))
            .Take(10)
            .ToArray();

        foreach (var connection in suspiciousConnections)
        {
            _stateStore.AddAlert(new AlertRecord(
                Timestamp: DateTimeOffset.UtcNow,
                Severity: _threatIntelService.IsBlockedRemote(connection.RemoteAddress, connection.RemotePort)
                    ? AlertSeverity.High
                    : AlertSeverity.Medium,
                Source: "network-scan",
                Title: _threatIntelService.IsBlockedRemote(connection.RemoteAddress, connection.RemotePort)
                    ? "Comunicacao com IOC de rede"
                    : "Comunicacao externa em porta sensivel",
                Details: $"{connection.ProcessName} -> {connection.RemoteAddress}:{connection.RemotePort}"));
        }

        _stateStore.UpdateJob(jobId, job =>
        {
            job.ProgressPercent = 100;
            job.Message = $"Scan de rede finalizado. Externas: {external}. Estabelecidas externas: {establishedExternal}.";
        });
    }

    private void MarkJobRunning(Guid jobId)
    {
        _stateStore.UpdateJob(jobId, job =>
        {
            job.Status = ScanJobStatus.Running;
            job.StartedAt = DateTimeOffset.UtcNow;
            job.Message = "Executando scan...";
            job.ProgressPercent = 1;
        });
    }

    private void MarkJobCompleted(Guid jobId)
    {
        _stateStore.UpdateJob(jobId, job =>
        {
            if (job.Status == ScanJobStatus.Failed)
            {
                return;
            }

            job.Status = ScanJobStatus.Completed;
            job.CompletedAt = DateTimeOffset.UtcNow;
            job.ProgressPercent = Math.Max(job.ProgressPercent, 100);
            if (string.IsNullOrWhiteSpace(job.Message))
            {
                job.Message = "Scan concluido.";
            }
        });
    }

    private IEnumerable<string> ResolveTargetFiles(string? target)
    {
        var maxFiles = Math.Clamp(_configuration.GetValue<int?>("Scanner:MaxFilesPerJob") ?? 10_000, 500, 100_000);

        if (!string.IsNullOrWhiteSpace(target))
        {
            target = Path.GetFullPath(target);
            if (File.Exists(target))
            {
                return [target];
            }

            if (Directory.Exists(target))
            {
                return EnumerateFilesSafe(target).Take(maxFiles);
            }
        }

        var defaults = _configuration.GetSection("Scanner:DefaultPaths").Get<string[]>() ?? [];
        var output = new List<string>();

        foreach (var configuredPath in defaults.Where(path => !string.IsNullOrWhiteSpace(path)))
        {
            try
            {
                var normalized = Path.GetFullPath(configuredPath);
                if (File.Exists(normalized))
                {
                    output.Add(normalized);
                }
                else if (Directory.Exists(normalized))
                {
                    output.AddRange(EnumerateFilesSafe(normalized).Take(maxFiles - output.Count));
                }
            }
            catch
            {
                // Path inválido é ignorado.
            }

            if (output.Count >= maxFiles)
            {
                break;
            }
        }

        return output.Distinct(StringComparer.OrdinalIgnoreCase).Take(maxFiles);
    }

    private static IEnumerable<string> EnumerateFilesSafe(string rootPath)
    {
        var stack = new Stack<string>();
        stack.Push(rootPath);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            string[] files;
            try
            {
                files = Directory.GetFiles(current);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                yield return file;
            }

            string[] directories;
            try
            {
                directories = Directory.GetDirectories(current);
            }
            catch
            {
                continue;
            }

            foreach (var directory in directories)
            {
                stack.Push(directory);
            }
        }
    }

    private static bool IsSuspiciousPath(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || executablePath == "<acesso-negado>")
        {
            return false;
        }

        var fullPath = Path.GetFullPath(executablePath);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var temp = Path.GetTempPath();

        return fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            && (fullPath.StartsWith(appData, StringComparison.OrdinalIgnoreCase)
                || fullPath.StartsWith(localAppData, StringComparison.OrdinalIgnoreCase)
                || fullPath.StartsWith(temp, StringComparison.OrdinalIgnoreCase));
    }

    private static int CombineRisk(int memoryRisk, int fileRisk, bool suspiciousPath)
    {
        var combined = (int)Math.Round((memoryRisk * 0.55) + (fileRisk * 0.45));
        if (suspiciousPath)
        {
            combined += 10;
        }

        return Math.Clamp(Math.Max(combined, Math.Max(memoryRisk, fileRisk)), 0, 100);
    }
}
