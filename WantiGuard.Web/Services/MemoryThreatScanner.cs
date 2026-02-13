using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class MemoryThreatScanner
{
    private readonly ThreatIntelService _threatIntelService;
    private readonly IConfiguration _configuration;

    public MemoryThreatScanner(ThreatIntelService threatIntelService, IConfiguration configuration)
    {
        _threatIntelService = threatIntelService;
        _configuration = configuration;
    }

    public MemoryAnalysisResult AnalyzeProcess(Process process, string executablePath)
    {
        var findings = new List<string>();
        var risk = 0;

        var moduleCount = 0;
        var unsignedModules = 0;
        var writablePathModules = 0;
        var maxModules = Math.Clamp(_configuration.GetValue<int?>("MemoryScanner:MaxModulesPerProcess") ?? 400, 64, 2_000);

        if (_threatIntelService.IsSuspiciousProcessName(process.ProcessName))
        {
            risk += 25;
            findings.Add("Nome de processo coincide com padrao suspeito.");
        }

        if (IsUserWritablePath(executablePath))
        {
            risk += 18;
            findings.Add("Executavel principal em path gravavel de usuario.");
        }

        try
        {
            moduleCount = process.Modules.Count;
            if (moduleCount > maxModules)
            {
                risk += 12;
                findings.Add($"Processo com quantidade anomala de modulos: {moduleCount}.");
            }

            var inspected = 0;
            foreach (ProcessModule module in process.Modules)
            {
                inspected++;
                if (inspected > maxModules)
                {
                    break;
                }

                var modulePath = module.FileName;
                if (string.IsNullOrWhiteSpace(modulePath))
                {
                    continue;
                }

                var writablePath = IsUserWritablePath(modulePath);
                if (writablePath)
                {
                    writablePathModules++;
                    risk += 6;
                }

                if (!IsDigitallySigned(modulePath))
                {
                    unsignedModules++;
                    risk += writablePath ? 6 : 2;
                }
            }
        }
        catch
        {
            findings.Add("Nao foi possivel ler todos os modulos em memoria.");
        }

        if (unsignedModules >= 10)
        {
            risk += 20;
            findings.Add($"Alto volume de modulos sem assinatura: {unsignedModules}.");
        }

        if (writablePathModules >= 3)
        {
            risk += 18;
            findings.Add($"Multiplos modulos carregados de path gravavel: {writablePathModules}.");
        }

        if (process.WorkingSet64 > 1_200L * 1024L * 1024L)
        {
            risk += 8;
            findings.Add("Uso de memoria elevado para o processo.");
        }

        if (risk < 20 && findings.Count == 0)
        {
            findings.Add("Sem indicadores fortes de injeção/memoria maliciosa.");
        }

        risk = Math.Clamp(risk, 0, 100);

        return new MemoryAnalysisResult(
            ProcessId: process.Id,
            ProcessName: process.ProcessName,
            RiskScore: risk,
            ModuleCount: moduleCount,
            UnsignedModuleCount: unsignedModules,
            WritableUserPathModuleCount: writablePathModules,
            Findings: findings);
    }

    private static bool IsUserWritablePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(path);
        }
        catch
        {
            return false;
        }

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var temp = Path.GetTempPath();
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        return normalized.StartsWith(appData, StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(localAppData, StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(temp, StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(profile, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDigitallySigned(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return !string.IsNullOrWhiteSpace(certificate.Thumbprint);
        }
        catch
        {
            return false;
        }
    }
}
