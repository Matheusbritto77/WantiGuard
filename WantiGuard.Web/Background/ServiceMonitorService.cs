using System.Diagnostics;
using System.Text.Json;
using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

namespace WantiGuard.Web.Background;

public sealed class ServiceMonitorService : BackgroundService
{
    private readonly SecurityStateStore _stateStore;
    private readonly ILogger<ServiceMonitorService> _logger;

    public ServiceMonitorService(SecurityStateStore stateStore, ILogger<ServiceMonitorService> logger)
    {
        _stateStore = stateStore;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var services = await QueryServicesAsync(stoppingToken);
                _stateStore.SetServices(services);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falha no monitor de servicos.");
                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: AlertSeverity.Low,
                    Source: "service",
                    Title: "Erro no monitor de servicos",
                    Details: ex.Message));
            }

            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
        }
    }

    private static async Task<IReadOnlyList<ServiceRecord>> QueryServicesAsync(CancellationToken cancellationToken)
    {
        // Usa PowerShell para obter JSON com propriedades estáveis, evitando parsing frágil
        // baseado em saída localizada do sc.exe.
        var command = "Get-Service | Select-Object -Property Name,Status | ConvertTo-Json -Compress";
        var output = await TryRunPowerShellAsync("pwsh", command, cancellationToken)
            ?? await TryRunPowerShellAsync("powershell", command, cancellationToken);

        if (string.IsNullOrWhiteSpace(output))
        {
            return [];
        }

        return ParseJson(output);
    }

    private static async Task<string?> TryRunPowerShellAsync(string shellName, string command, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = shellName,
            Arguments = $"-NoProfile -Command \"{command}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        try
        {
            using var process = new Process { StartInfo = startInfo };
            process.Start();

            var output = await process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken);

            if (process.ExitCode != 0)
            {
                return null;
            }

            return output;
        }
        catch
        {
            return null;
        }
    }

    private static IReadOnlyList<ServiceRecord> ParseJson(string output)
    {
        var services = new List<ServiceRecord>();

        using var document = JsonDocument.Parse(output);

        if (document.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in document.RootElement.EnumerateArray())
            {
                AppendRecord(element, services);
            }
        }
        else if (document.RootElement.ValueKind == JsonValueKind.Object)
        {
            AppendRecord(document.RootElement, services);
        }

        return services;
    }

    private static void AppendRecord(JsonElement element, ICollection<ServiceRecord> output)
    {
        var name = element.TryGetProperty("Name", out var nameElement)
            ? nameElement.GetString()
            : null;
        var status = element.TryGetProperty("Status", out var statusElement)
            ? statusElement.ToString()
            : "Unknown";

        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        output.Add(new ServiceRecord(
            ServiceName: name,
            Status: status ?? "Unknown"));
    }
}
