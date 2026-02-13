using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

namespace WantiGuard.Web.Background;

public sealed class NetworkMonitorService : BackgroundService
{
    private readonly SecurityStateStore _stateStore;
    private readonly TcpConnectionInspector _connectionInspector;
    private readonly ThreatIntelService _threatIntelService;
    private readonly ILogger<NetworkMonitorService> _logger;
    private readonly HashSet<string> _observedExternal = new(StringComparer.OrdinalIgnoreCase);

    public NetworkMonitorService(
        SecurityStateStore stateStore,
        TcpConnectionInspector connectionInspector,
        ThreatIntelService threatIntelService,
        ILogger<NetworkMonitorService> logger)
    {
        _stateStore = stateStore;
        _connectionInspector = connectionInspector;
        _threatIntelService = threatIntelService;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var connections = _connectionInspector.GetActiveConnections();
                _stateStore.SetConnections(connections);

                foreach (var connection in connections.Where(c => c.IsExternal))
                {
                    var key = $"{connection.ProcessId}|{connection.RemoteAddress}|{connection.RemotePort}|{connection.State}";
                    if (_observedExternal.Add(key))
                    {
                        var isIocMatch = _threatIntelService.IsBlockedRemote(connection.RemoteAddress, connection.RemotePort);
                        _stateStore.AddAlert(new AlertRecord(
                            Timestamp: DateTimeOffset.UtcNow,
                            Severity: isIocMatch ? AlertSeverity.High : AlertSeverity.Low,
                            Source: "network",
                            Title: isIocMatch ? "Comunicacao com IOC de rede" : "Nova comunicacao externa",
                            Details: $"{connection.ProcessName} ({connection.ProcessId}) -> {connection.RemoteAddress}:{connection.RemotePort}"));
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falha no monitor de rede.");
                _stateStore.AddAlert(new AlertRecord(
                    Timestamp: DateTimeOffset.UtcNow,
                    Severity: AlertSeverity.Medium,
                    Source: "network",
                    Title: "Erro no monitor de rede",
                    Details: ex.Message));
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
