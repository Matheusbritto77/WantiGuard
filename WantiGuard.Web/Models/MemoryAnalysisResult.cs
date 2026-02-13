namespace WantiGuard.Web.Models;

public sealed record MemoryAnalysisResult(
    int ProcessId,
    string ProcessName,
    int RiskScore,
    int ModuleCount,
    int UnsignedModuleCount,
    int WritableUserPathModuleCount,
    IReadOnlyList<string> Findings
)
{
    public bool IsSuspicious => RiskScore >= 60;
}
