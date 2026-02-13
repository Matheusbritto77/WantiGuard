using System.Text.Json.Serialization;
using WantiGuard.Web.Background;
using WantiGuard.Web.Models;
using WantiGuard.Web.Services;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = ResolveContentRootPath()
});

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddSingleton<SecurityStateStore>();
builder.Services.AddSingleton<ScanQueue>();
builder.Services.AddSingleton<ThreatIntelService>();
builder.Services.AddSingleton<FileRiskAnalyzer>();
builder.Services.AddSingleton<MemoryThreatScanner>();
builder.Services.AddSingleton<QuarantineService>();
builder.Services.AddSingleton<TcpConnectionInspector>();
builder.Services.AddSingleton<WatchPathService>();
builder.Services.AddSingleton<ScanOrchestrator>();

builder.Services.AddHostedService<NetworkMonitorService>();
builder.Services.AddHostedService<ProcessMonitorService>();
builder.Services.AddHostedService<ServiceMonitorService>();
builder.Services.AddHostedService<ScanWorkerService>();
builder.Services.AddHostedService<RuntimeProtectionService>();

var app = builder.Build();

var watchPathService = app.Services.GetRequiredService<WatchPathService>();
watchPathService.Initialize(builder.Configuration.GetSection("Watchers:Paths").Get<string[]>() ?? []);

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/overview", (SecurityStateStore stateStore) =>
{
    return Results.Ok(stateStore.GetOverview());
});

app.MapGet("/api/alerts", (SecurityStateStore stateStore, int? take) =>
{
    return Results.Ok(stateStore.GetAlerts(take ?? 100));
});

app.MapGet("/api/network/connections", (SecurityStateStore stateStore) =>
{
    return Results.Ok(stateStore.GetConnections());
});

app.MapGet("/api/system/processes", (SecurityStateStore stateStore) =>
{
    return Results.Ok(stateStore.GetProcesses());
});

app.MapGet("/api/system/services", (SecurityStateStore stateStore) =>
{
    return Results.Ok(stateStore.GetServices());
});

app.MapGet("/api/scans/jobs", (SecurityStateStore stateStore) =>
{
    return Results.Ok(stateStore.GetJobs());
});

app.MapPost("/api/scans/start", (ScanStartRequest request, ScanOrchestrator orchestrator) =>
{
    var jobId = orchestrator.StartScan(request.Type, request.Target);
    return Results.Ok(new { JobId = jobId });
});

app.MapPost("/api/protection/precheck", async (
    PreExecutionCheckRequest request,
    FileRiskAnalyzer analyzer,
    IConfiguration configuration,
    CancellationToken cancellationToken) =>
{
    if (string.IsNullOrWhiteSpace(request.Path))
    {
        return Results.BadRequest(new { Error = "Path e obrigatorio." });
    }

    var scan = await analyzer.AnalyzeAsync(request.Path, cancellationToken);
    if (scan is null)
    {
        return Results.Ok(new PreExecutionCheckResponse(
            Path: request.Path,
            Exists: File.Exists(request.Path),
            AllowedToExecute: true,
            RiskScore: 0,
            Reasons: ["Arquivo nao acessivel para analise."],
            Sha256: null,
            IsSigned: null,
            Signer: null));
    }

    var blockThreshold = Math.Clamp(configuration.GetValue<int?>("Protection:BlockRiskThreshold") ?? 85, 10, 100);
    return Results.Ok(new PreExecutionCheckResponse(
        Path: scan.Path,
        Exists: true,
        AllowedToExecute: scan.RiskScore < blockThreshold,
        RiskScore: scan.RiskScore,
        Reasons: scan.Reasons,
        Sha256: scan.Sha256,
        IsSigned: scan.IsSigned,
        Signer: scan.Signer));
});

app.MapGet("/api/protection/status", (IConfiguration configuration) =>
{
    return Results.Ok(new
    {
        RuntimeGuardEnabled = configuration.GetValue<bool>("Protection:EnableRuntimeGuard"),
        TerminateHighRiskProcess = configuration.GetValue<bool>("Protection:TerminateHighRiskProcess"),
        AlertRiskThreshold = configuration.GetValue<int?>("Protection:AlertRiskThreshold") ?? 65,
        BlockRiskThreshold = configuration.GetValue<int?>("Protection:BlockRiskThreshold") ?? 85,
        QuarantineEnabled = configuration.GetValue<bool>("Quarantine:Enabled")
    });
});

app.MapGet("/api/watch-paths", (WatchPathService watcherService) =>
{
    return Results.Ok(watcherService.GetPaths());
});

app.MapPost("/api/watch-paths", (WatchPathRequest request, WatchPathService watcherService) =>
{
    if (!watcherService.TryAddPath(request.Path, out var error))
    {
        return Results.BadRequest(new { Error = error });
    }

    return Results.Ok(new { Message = "Path monitorado com sucesso." });
});

app.MapDelete("/api/watch-paths", (string path, WatchPathService watcherService) =>
{
    if (!watcherService.TryRemovePath(path, out var error))
    {
        return Results.BadRequest(new { Error = error });
    }

    return Results.Ok(new { Message = "Path removido com sucesso." });
});

app.MapFallbackToFile("index.html");

app.Run();

static string ResolveContentRootPath()
{
    var current = new DirectoryInfo(AppContext.BaseDirectory);

    while (current is not null)
    {
        var hasWebRoot = Directory.Exists(Path.Combine(current.FullName, "wwwroot"));
        var hasProject = current.GetFiles("*.csproj", SearchOption.TopDirectoryOnly).Length > 0;
        if (hasWebRoot && hasProject)
        {
            return current.FullName;
        }

        current = current.Parent;
    }

    return Directory.GetCurrentDirectory();
}
