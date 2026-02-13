using System.Diagnostics;
using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

namespace WantiGuard.Web.Background;

public sealed class RuntimeProtectionService : BackgroundService
{
    private readonly SecurityStateStore _stateStore;
    private readonly FileRiskAnalyzer _fileRiskAnalyzer;
    private readonly MemoryThreatScanner _memoryThreatScanner;
    private readonly QuarantineService _quarantineService;
    private readonly IConfiguration _configuration;
    private readonly ILogger<RuntimeProtectionService> _logger;
    private readonly HashSet<int> _knownPids = [];

    public RuntimeProtectionService(
        SecurityStateStore stateStore,
        FileRiskAnalyzer fileRiskAnalyzer,
        MemoryThreatScanner memoryThreatScanner,
        QuarantineService quarantineService,
        IConfiguration configuration,
        ILogger<RuntimeProtectionService> logger)
    {
        _stateStore = stateStore;
        _fileRiskAnalyzer = fileRiskAnalyzer;
        _memoryThreatScanner = memoryThreatScanner;
        _quarantineService = quarantineService;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var enabled = _configuration.GetValue<bool>("Protection:EnableRuntimeGuard");
        if (!enabled)
        {
            _logger.LogInformation("RuntimeProtectionService desabilitado por configuracao.");
            return;
        }

        var intervalMs = Math.Clamp(_configuration.GetValue<int?>("Protection:RuntimeCheckIntervalMs") ?? 1200, 300, 10_000);
        var alertThreshold = Math.Clamp(_configuration.GetValue<int?>("Protection:AlertRiskThreshold") ?? 65, 10, 100);
        var blockThreshold = Math.Clamp(_configuration.GetValue<int?>("Protection:BlockRiskThreshold") ?? 85, 10, 100);
        var blockEnabled = _configuration.GetValue<bool>("Protection:TerminateHighRiskProcess");
        var ownPid = Environment.ProcessId;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var processes = Process.GetProcesses();
                var currentPids = processes.Select(process => process.Id).ToHashSet();
                foreach (var process in processes)
                {
                    try
                    {
                        if (process.Id == ownPid || !_knownPids.Add(process.Id))
                        {
                            continue;
                        }

                        var path = TryGetExecutablePath(process);
                        if (string.IsNullOrWhiteSpace(path) || path == "<acesso-negado>" || !File.Exists(path))
                        {
                            continue;
                        }

                        var fileResult = await _fileRiskAnalyzer.AnalyzeAsync(path, stoppingToken);
                        if (fileResult is null)
                        {
                            continue;
                        }

                        var memory = _memoryThreatScanner.AnalyzeProcess(process, path);
                        var combinedRisk = ComputeCombinedRisk(fileResult.RiskScore, memory.RiskScore);

                        if (combinedRisk >= alertThreshold)
                        {
                            var severity = combinedRisk >= blockThreshold ? AlertSeverity.Critical : AlertSeverity.High;
                            var details = $"{process.ProcessName} ({process.Id}) | Score: {combinedRisk} | Arquivo: {path} | Motivos: {string.Join("; ", fileResult.Reasons.Take(4).Concat(memory.Findings.Take(2)))}";

                            _stateStore.AddAlert(new AlertRecord(
                                Timestamp: DateTimeOffset.UtcNow,
                                Severity: severity,
                                Source: "runtime-guard",
                                Title: "Processo em execucao com alto risco",
                                Details: details));
                        }

                        if (blockEnabled && combinedRisk >= blockThreshold)
                        {
                            await AttemptBlockAsync(process, fileResult, combinedRisk, stoppingToken);
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(ex, "Falha em avaliacao runtime de processo.");
                    }
                    finally
                    {
                        process.Dispose();
                    }
                }

                _knownPids.IntersectWith(currentPids);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Erro na protecao runtime.");
                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: AlertSeverity.Medium,
                    Source: "runtime-guard",
                    Title: "Erro no guard de execucao",
                    Details: ex.Message));
            }

            await Task.Delay(intervalMs, stoppingToken);
        }
    }

    private async Task AttemptBlockAsync(Process process, FileScanResult fileResult, int combinedRisk, CancellationToken cancellationToken)
    {
        var killed = false;
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync(cancellationToken);
                killed = true;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Nao foi possivel encerrar processo de alto risco PID {Pid}.", process.Id);
        }

        string? quarantinePath = null;
        var quarantined = false;
        if (killed && fileResult.IsThreat)
        {
            quarantined = _quarantineService.TryQuarantine(
                fileResult.Path,
                fileResult.RiskScore,
                fileResult.Reasons,
                out quarantinePath);
        }

        _stateStore.AddAlert(new AlertRecord(
            Timestamp: DateTimeOffset.UtcNow,
            Severity: AlertSeverity.Critical,
            Source: "runtime-guard",
            Title: killed ? "Processo malicioso bloqueado" : "Tentativa de bloqueio falhou",
            Details: killed
                ? $"{process.ProcessName} ({process.Id}) finalizado. Score: {combinedRisk}. Quarentena: {(quarantined ? quarantinePath : "nao aplicada")}."
                : $"{process.ProcessName} ({process.Id}) nao foi finalizado. Score: {combinedRisk}."));
    }

    private static int ComputeCombinedRisk(int fileRisk, int memoryRisk)
    {
        var weighted = (int)Math.Round((fileRisk * 0.65) + (memoryRisk * 0.35));
        return Math.Clamp(Math.Max(weighted, Math.Max(fileRisk, memoryRisk)), 0, 100);
    }

    private static string TryGetExecutablePath(Process process)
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
}
