using System.Diagnostics;
using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

namespace WantiGuard.Web.Background;

public sealed class ProcessMonitorService : BackgroundService
{
    private readonly SecurityStateStore _stateStore;
    private readonly MemoryThreatScanner _memoryThreatScanner;
    private readonly FileRiskAnalyzer _fileRiskAnalyzer;
    private readonly IConfiguration _configuration;
    private readonly ILogger<ProcessMonitorService> _logger;
    private readonly HashSet<int> _knownPids = [];

    public ProcessMonitorService(
        SecurityStateStore stateStore,
        MemoryThreatScanner memoryThreatScanner,
        FileRiskAnalyzer fileRiskAnalyzer,
        IConfiguration configuration,
        ILogger<ProcessMonitorService> logger)
    {
        _stateStore = stateStore;
        _memoryThreatScanner = memoryThreatScanner;
        _fileRiskAnalyzer = fileRiskAnalyzer;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var riskThreshold = Math.Clamp(_configuration.GetValue<int?>("MemoryScanner:AlertRiskThreshold") ?? 55, 10, 100);
        var deepScanTopN = Math.Clamp(_configuration.GetValue<int?>("MemoryScanner:DeepScanTopNPerCycle") ?? 60, 10, 500);
        var highMemoryMb = Math.Clamp(_configuration.GetValue<int?>("MemoryScanner:DeepScanMemoryThresholdMb") ?? 300, 64, 8_192);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var snapshots = new List<ProcessRecord>();
                var deepScanBudget = deepScanTopN;
                foreach (var process in Process.GetProcesses())
                {
                    try
                    {
                        var path = TryGetPath(process);
                        var isNewProcess = !_knownPids.Contains(process.Id);
                        var isSuspiciousPath = IsSuspiciousProcess(path);
                        var requiresDeepScan = deepScanBudget > 0 && (isNewProcess || isSuspiciousPath || process.WorkingSet64 >= highMemoryMb * 1024L * 1024L);

                        MemoryAnalysisResult memory;
                        if (requiresDeepScan)
                        {
                            memory = _memoryThreatScanner.AnalyzeProcess(process, path);
                            deepScanBudget--;
                        }
                        else
                        {
                            memory = new MemoryAnalysisResult(
                                ProcessId: process.Id,
                                ProcessName: process.ProcessName,
                                RiskScore: 0,
                                ModuleCount: 0,
                                UnsignedModuleCount: 0,
                                WritableUserPathModuleCount: 0,
                                Findings: ["Coleta leve (deep scan nao aplicado neste ciclo)."]);
                        }

                        FileScanResult? fileResult = null;
                        if (File.Exists(path) && (memory.RiskScore >= 35 || isSuspiciousPath))
                        {
                            fileResult = await _fileRiskAnalyzer.AnalyzeAsync(path, stoppingToken);
                        }

                        var combinedRisk = CombineRisk(memory.RiskScore, fileResult?.RiskScore ?? 0, isSuspiciousPath);
                        var suspicious = combinedRisk >= riskThreshold;
                        var findings = BuildFindings(memory, fileResult, suspicious);
                        var reason = findings.Count > 0 ? string.Join(" | ", findings.Take(2)) : null;

                        var record = new ProcessRecord(
                            ProcessId: process.Id,
                            Name: process.ProcessName,
                            ExecutablePath: path,
                            WorkingSetMb: Math.Round(process.WorkingSet64 / 1024d / 1024d, 2),
                            StartTime: TryGetStartTime(process),
                            IsSuspicious: suspicious,
                            SuspicionReason: reason,
                            RiskScore: combinedRisk,
                            Findings: findings);

                        snapshots.Add(record);
                        if (snapshots.Count % 40 == 0)
                        {
                            _stateStore.SetProcesses(snapshots);
                        }

                        if (_knownPids.Add(process.Id) && suspicious)
                        {
                            _stateStore.AddAlert(new AlertRecord(
                                Timestamp: DateTimeOffset.UtcNow,
                                Severity: AlertSeverity.Medium,
                                Source: "process",
                                Title: "Processo suspeito iniciado",
                                Details: $"{record.Name} ({record.ProcessId}) em {record.ExecutablePath}. Score: {record.RiskScore}."));
                        }
                    }
                    catch
                    {
                        // Processo pode encerrar entre leitura e coleta.
                    }
                    finally
                    {
                        process.Dispose();
                    }
                }

                _stateStore.SetProcesses(snapshots);
                _knownPids.IntersectWith(snapshots.Select(p => p.ProcessId));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falha no monitor de processos.");
                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: AlertSeverity.Medium,
                    Source: "process",
                    Title: "Erro no monitor de processos",
                    Details: ex.Message));
            }

            await Task.Delay(TimeSpan.FromSeconds(8), stoppingToken);
        }
    }

    private static string TryGetPath(Process process)
    {
        try
        {
            return process.MainModule?.FileName ?? "<acesso-negado>";
        }
        catch
        {
            return "<acesso-negado>";
        }
    }

    private static DateTimeOffset? TryGetStartTime(Process process)
    {
        try
        {
            return new DateTimeOffset(process.StartTime);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsSuspiciousProcess(string executablePath)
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

    private static IReadOnlyList<string> BuildFindings(MemoryAnalysisResult memory, FileScanResult? file, bool suspicious)
    {
        var findings = new List<string>();
        if (file is not null)
        {
            findings.AddRange(file.Reasons.Take(3));
        }

        findings.AddRange(memory.Findings.Take(3));

        if (!suspicious && findings.Count == 0)
        {
            findings.Add("Sem sinais relevantes.");
        }

        return findings.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
